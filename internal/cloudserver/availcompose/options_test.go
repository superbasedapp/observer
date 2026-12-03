package availcompose

import (
	"errors"
	"strings"
	"testing"
	"time"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// TestParseExceptReach is one case per accepted word, plus a refusal.
func TestParseExceptReach(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want bool
	}{{"", false}, {"off", false}, {"OFF", false}, {" on ", true}, {"on", true}}
	for _, c := range cases {
		v, want := c.in, c.want
		got, err := ParseExceptReach(v)
		if err != nil || got != want {
			t.Errorf("ParseExceptReach(%q) = %v, %v; want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"true", "1", "yes", "enabled"} {
		if _, err := ParseExceptReach(v); err == nil || !strings.Contains(err.Error(), EnvExceptReach) {
			t.Errorf("ParseExceptReach(%q) = %v, want an error naming %s", v, err, EnvExceptReach)
		}
	}
}

// TestComposeRefusesExceptWhileOff (integration review of merge/w4-assist,
// item 2): a host built before the except reach refuses a whole envelope
// that carries it and keeps the old one, so the composer never emits it
// unless the issuer turned it on. Off (the default), an except row is a
// problem and no body is produced; on, it composes.
func TestComposeRefusesExceptWhileOff(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	inputs := []Input{
		{Section: SectionComponents, Key: "org.aigateway", Value: []byte(`{"reach":"except","orgs":["` + orgA + `"]}`), Reason: "incident", Author: "staff:a"},
		{Section: SectionComponents, Key: "org.security", Value: []byte(`{"reach":"named","orgs":["` + orgA + `"]}`), Reason: "r", Author: "staff:a"},
	}
	for name, compose := range map[string]func() (Composed, error){
		"Compose":                  func() (Composed, error) { return Compose(inputs, now) },
		"ComposeWith zero Options": func() (Composed, error) { return ComposeWith(inputs, now, Options{}) },
	} {
		got, err := compose()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.JSON != nil || len(got.Problems) != 1 || got.Problems[0].Key != "org.aigateway" || !strings.Contains(got.Problems[0].Reason, EnvExceptReach) {
			t.Fatalf("%s: problems %v body %s, want one except problem and no body", name, got.Problems, got.JSON)
		}
	}
	got, err := ComposeWith(inputs, now, Options{ExceptReach: true})
	if err != nil || len(got.Problems) != 0 {
		t.Fatalf("ExceptReach on: %v %v", err, got.Problems)
	}
	if len(got.Body.Components) != 2 || got.Body.Components[0].Reach != pc.ReachExcept {
		t.Fatalf("ExceptReach on: components %+v", got.Body.Components)
	}
	// The pre-change forms (named, off) compose either way.
	legacy := []Input{{Section: SectionComponents, Key: "org.aigateway", Value: []byte(`{"reach":"off"}`), Reason: "r", Author: "staff:a"}}
	if got, err := Compose(legacy, now); err != nil || len(got.Problems) != 0 {
		t.Fatalf("an off row with the except reach off: %v %v", err, got.Problems)
	}
}

// TestToggleRefusesExceptWhileOff: with the except reach off (the default
// Options), switching a default-on component off for one org writes no
// except row (ErrToggle naming the switch); the changes that write a
// pre-change form, or remove the row, still go through.
func TestToggleRefusesExceptWhileOff(t *testing.T) {
	t.Parallel()
	const comp = "org.aigateway"
	exceptA := `{"reach":"except","orgs":["` + orgA + `"]}`
	exceptAB := `{"reach":"except","orgs":["` + orgB + `","` + orgA + `"]}`
	namedA := `{"reach":"named","orgs":["` + orgA + `"]}`
	cases := []struct {
		name    string
		current string
		org     string
		on      bool
		refused bool
		want    string
	}{
		{"no row, off: refused", "", orgA, false, true, ""},
		{"stage default, off: refused", `{"reach":"stage-default"}`, orgA, false, true, ""},
		{"except, off, add: refused", exceptA, orgB, false, true, ""},
		// Review item 1: turning one org back on only shrinks a stored except
		// list, so it goes through with the switch off (staff clear the row
		// one org at a time).
		{"except, on, remove one: the list shrinks", exceptAB, orgB, true, false, exceptA},
		{"except, off, another org: refused (grows the list)", exceptAB, "11111111-2222-4333-8444-555555555555", false, true, ""},
		{"except, on, the last: the row goes", exceptA, orgA, true, false, ""},
		// L-453: off for one org on a default-on component is always a deny
		// list, so with the switch off it is refused, never a named list.
		{"named, off: refused (a deny list)", namedA, orgA, false, true, ""},
		{"named, on: the floor, nothing to do", namedA, orgA, true, false, namedA},
		{"no row, on: nothing to do", "", orgA, true, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var current []byte
			if c.current != "" {
				current = []byte(c.current)
			}
			for name, fn := range map[string]func() (Toggled, error){
				"Toggle":     func() (Toggled, error) { return Toggle(comp, current, c.org, c.on) },
				"ToggleWith": func() (Toggled, error) { return ToggleWith(comp, current, c.org, c.on, Options{}) },
			} {
				got, err := fn()
				if c.refused {
					if !errors.Is(err, ErrToggle) || !strings.Contains(err.Error(), EnvExceptReach) {
						t.Fatalf("%s: err = %v, want ErrToggle naming %s", name, err, EnvExceptReach)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if string(got.Value) != c.want {
					t.Errorf("%s: value %s, want %s", name, got.Value, c.want)
				}
			}
		})
	}
	// org.security (off at the floor) never needs the except reach.
	if got, err := Toggle("org.security", nil, orgA, true); err != nil || !got.Changed {
		t.Fatalf("org.security on: %v %+v", err, got)
	}
}

// TestStoredExceptRowSaysHowToFixIt (review of fix/w4-gw-review, item 1): with
// the switch off, a stored except row holds every issue (leaving it out would
// re-offer the component to the orgs it denies), so its problem names the
// row, the orgs and both fixes; with the switch on, one org turned back on in
// a multi-org list leaves the others denied.
func TestStoredExceptRowSaysHowToFixIt(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	got, err := ComposeWith([]Input{{Section: SectionComponents, Key: "org.aigateway", Value: []byte(`{"reach":"except","orgs":["` + orgA + `","` + orgB + `"]}`), Reason: "r", Author: "staff:a"}}, now, Options{})
	if err != nil || len(got.Problems) != 1 {
		t.Fatalf("%v %v", err, got.Problems)
	}
	r := got.Problems[0].Reason
	for _, want := range []string{"org.aigateway", orgA, orgB, "2 org(s)", EnvExceptReach, "Rolling the except reach", "PUT or DELETE /staff/api/availability/components/org.aigateway", "offer org.aigateway to those orgs again"} {
		if !strings.Contains(r, want) {
			t.Errorf("reason lacks %q: %s", want, r)
		}
	}
	on := Options{ExceptReach: true}
	cur := []byte(`{"reach":"except","orgs":["` + orgB + `","` + orgA + `"]}`)
	tg, err := ToggleWith("org.aigateway", cur, orgA, true, on)
	if err != nil || !tg.Changed || string(tg.Value) != `{"reach":"except","orgs":["`+orgB+`"]}` {
		t.Fatalf("switch on, A back on: %v %+v %s", err, tg, tg.Value)
	}
}

// TestCheckInputReach: the raw staff write refuses an except value while the
// switch is off, takes it when on, and leaves other sections and reaches be.
func TestCheckInputReach(t *testing.T) {
	t.Parallel()
	except := []byte(`{"reach":"except","orgs":["` + orgA + `"]}`)
	if err := CheckInputReach(SectionComponents, "org.aigateway", except, Options{}); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), EnvExceptReach) {
		t.Fatalf("switch off: %v", err)
	}
	if err := CheckInputReach(SectionComponents, "org.aigateway", except, Options{ExceptReach: true}); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	if err := CheckInputReach(SectionComponents, "org.aigateway", []byte(`{"reach":"named","orgs":["`+orgA+`"]}`), Options{}); err != nil {
		t.Fatalf("named: %v", err)
	}
	if err := CheckInputReach(SectionOrgControls, orgA, []byte(`{"org":"`+orgA+`"}`), Options{}); err != nil {
		t.Fatalf("org_controls: %v", err)
	}
}
