package scrub

import (
	"fmt"
	"strings"
	"testing"
)

// phiOne runs FindPIIScan for one category and returns the sliced values.
func phiOne(t *testing.T, text, category string) []string {
	t.Helper()
	matches, complete := FindPIIScan(text, []string{category})
	if !complete {
		t.Fatalf("FindPIIScan(%q) reported itself incomplete", text)
	}
	var out []string
	for _, m := range matches {
		if m.Category != category {
			t.Fatalf("category filter %q returned %+v", category, m)
		}
		out = append(out, text[m.Start:m.End])
	}
	return out
}

// TestMRNRule pins the medical record number rule (M40): a validated shape
// plus a required, whole-word-aware context word; spans exact; placeholder
// runs and published test values refused.
func TestMRNRule(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"mrn colon", "patient MRN: 00482913 seen today", "00482913"},
		{"mrn prefix glued", "chart MRN4829137 updated", "MRN4829137"},
		{"letter prefix with hyphen", "medical record number AB-4829137 on file", "AB-4829137"},
		{"medical records plural", "see the medical records for 5839201", "5839201"},
		{"patient id", "Patient ID 7731905 was transferred", "7731905"},
		{"hospital number", "hospital number 9920318", "9920318"},
		{"chart number", "chart number 4417302", "4417302"},
		{"ten digits", "MRN 4829137561", "4829137561"},
		{"mrn in parentheses", "the record (MRN) is 3392017", "3392017"},
		{"no context", "order 4829137 shipped", ""},
		{"number alone is not context", "ticket number 4829137", ""},
		{"mRNA is not mrn", "the mRNA batch 4829137 was stored", ""},
		{"too short", "MRN 48291", ""},
		{"too long", "MRN 48291375612", ""},
		{"all one digit", "MRN 1111111", ""},
		{"ascending run", "MRN 1234567", ""},
		{"descending run", "MRN 9876543", ""},
		{"published test value (fake SSN)", "MRN 078051120", ""},
		{"repeated block test value", "MRN 42484248", ""},
		{"four letter prefix", "MRN ABCD4829137", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := phiOne(t, c.text, PIICategoryMRN)
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("FindPII(%q) = %v, want none", c.text, got)
				}
				return
			}
			if len(got) != 1 || got[0] != c.want {
				t.Fatalf("FindPII(%q) = %v, want [%s]", c.text, got, c.want)
			}
		})
	}
	// The same value without its context word is not matched.
	if got := phiOne(t, "reference 00482913 seen today", PIICategoryMRN); len(got) != 0 {
		t.Fatalf("value without context matched: %v", got)
	}
	// Lead ruling L-226 (W2M-32): an empty category list keeps the set it had
	// before the M40 rules, so unfiltered the MRN is not matched; named
	// beside another category, it is found by category among the other rows.
	const mixed = "card 4532015112830366, patient MRN: 00482913"
	if all := FindPII(mixed, nil); len(all) != 1 || all[0].Category != PIICategoryCard {
		t.Fatalf("unfiltered = %+v, want the card only", all)
	}
	named := FindPII(mixed, []string{PIICategoryCard, PIICategoryMRN})
	if len(named) != 2 || named[0].Category != PIICategoryCard || named[1].Category != PIICategoryMRN {
		t.Fatalf("named = %+v", named)
	}

	// Validation before the cap (W1R-4): more than maxPIIFindings decoys
	// that fail validation (with context) or context (valid shape) come
	// before one real MRN, and the real one is still found.
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString("mrn 1111111\n")
	}
	b.WriteString(filler)
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "order %07d\n", 4829000+i)
	}
	b.WriteString(filler)
	b.WriteString("patient MRN: 00482913 seen today")
	text := b.String()
	if got := phiOne(t, text, PIICategoryMRN); len(got) != 1 || got[0] != "00482913" {
		t.Fatalf("after 200 decoys: %v, want [00482913]", got)
	}

	// A candidate budget overrun reports the scan incomplete.
	var over strings.Builder
	for i := 0; i <= maxPHICandidates; i++ {
		fmt.Fprintf(&over, "x %07d\n", 4000000+i)
	}
	if _, complete := FindPIIScan(over.String(), []string{PIICategoryMRN}); complete {
		t.Fatal("more MRN-shaped candidates than maxPHICandidates: reported complete")
	}
}

// TestHasContextToken pins the whole-word match the short abbreviations
// use: a letter on either side refuses, anything else accepts.
func TestHasContextToken(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"dos 01/02/2024", true},
		{"(dos) 01/02/2024", true},
		{"dos:01/02/2024", true},
		{"windows 01/02/2024", false},
		{"dosage 01/02/2024", false},
		{"windows dos 01/02/2024", true},
	}
	for _, c := range cases {
		lower := asciiLower(c.text)
		at := strings.Index(lower, "01/")
		if got := hasContextToken(lower, at, at+10, phiContextRadius, []string{"dos"}); got != c.want {
			t.Errorf("hasContextToken(%q) = %v, want %v", c.text, got, c.want)
		}
	}
}
