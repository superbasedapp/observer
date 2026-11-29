package fixture

import "testing"

// Every recorded size regenerates byte-identically (sha256) at the recorded
// token count, and the counts equal the totals the real encoder reported.
func TestFixtureRegeneratesExactly(t *testing.T) {
	f, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sizes) != len(Standard) {
		t.Fatalf("fixture.json has %d sizes, Standard %d", len(f.Sizes), len(Standard))
	}
	want := map[string]int{"200": 200, "1k": 1000, "2k": 2000, "20k": 20000, "100k": 100000, "518kb": 96741}
	for _, s := range f.Sizes {
		p, err := f.Prompt(s.Name)
		if err != nil {
			t.Fatal(err)
		}
		if p.Tokens != want[s.Name] {
			t.Errorf("%s: %d tokens, encoder said %d", s.Name, p.Tokens, want[s.Name])
		}
		if s.TargetTokens > 0 && p.Tokens != s.TargetTokens {
			t.Errorf("%s: %d tokens, target %d", s.Name, p.Tokens, s.TargetTokens)
		}
		if len(p.Text) != s.Bytes {
			t.Errorf("%s: %d bytes, recorded %d", s.Name, len(p.Text), s.Bytes)
		}
	}
	if _, err := f.Prompt("nope"); err == nil {
		t.Error("unknown size must fail")
	}
}

func TestOutputText(t *testing.T) {
	if OutputText(3) != "ok ok ok" || OutputText(0) != "" || OutputText(1) != "ok" {
		t.Error("OutputText")
	}
}
