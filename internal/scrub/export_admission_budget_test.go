package scrub

import (
	"fmt"
	"strings"
	"testing"
)

// filler keeps the decoys more than phiContextRadius bytes away from the
// real value's context word, so only the real value can be accepted.
var filler = "\n" + strings.Repeat("the claim was reviewed and filed. ", 4) + "\n"

// npiDecoys is n ten-digit order numbers in the NPI shape, none of them a
// valid NPI.
func npiDecoys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		v := fmt.Sprintf("1%09d", i)
		if npiValid(v) {
			v = v[:9] + string('0'+(v[9]-'0'+1)%10)
		}
		b.WriteString("order " + v + "\n")
	}
	return b.String()
}

// deaDecoys is n codes in the DEA shape, none with a valid checksum.
func deaDecoys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		v := fmt.Sprintf("AB%07d", i)
		if deaValid(v) {
			v = v[:8] + string('0'+(v[8]-'0'+1)%10)
		}
		b.WriteString("code " + v + "\n")
	}
	return b.String()
}

// numericDecoys is n nine-digit reference numbers: each one a numeric run
// the card, SSN, Aadhaar and phone rows examine.
func numericDecoys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "ref %09d;\n", i)
	}
	return b.String()
}

// TestFindPIIDecoysDoNotHideAValidatedID is review W1R-4: shape matches that
// fail validation (decoys) never use up a detector's cap, so a real NPI, DEA
// number or card number after any number of decoys is found, and the scan
// reports itself complete. Before, the PHI rules validated only the first 64
// raw matches and the numeric pre-pass examined only the first 4,096 runs,
// so the real value at the end was never looked at.
func TestFindPIIDecoysDoNotHideAValidatedID(t *testing.T) {
	cases := []struct {
		name, text, category, value string
	}{
		{"64 npi decoys", npiDecoys(64) + filler + "provider NPI 1245319599 on the claim", PIICategoryNPI, "1245319599"},
		{"5000 npi decoys", npiDecoys(5000) + filler + "provider NPI 1245319599 on the claim", PIICategoryNPI, "1245319599"},
		{"200 dea decoys", deaDecoys(200) + filler + "prescriber DEA number AB1234563", PIICategoryDEA, "AB1234563"},
		{"5000 numeric runs", numericDecoys(5000) + filler + "card on file: 4532015112830366", PIICategoryCard, "4532015112830366"},
	}
	for _, c := range cases {
		for _, cats := range [][]string{nil, {c.category}} {
			t.Run(fmt.Sprintf("%s/%v", c.name, cats), func(t *testing.T) {
				matches, complete := FindPIIScan(c.text, cats)
				if !complete {
					t.Fatal("the scan reported itself incomplete within its budget")
				}
				found := false
				for _, m := range matches {
					if m.Category == c.category && c.text[m.Start:m.End] == c.value {
						found = true
					}
				}
				if !found {
					t.Fatalf("the real %s %s after the decoys was not found: %+v", c.category, c.value, matches)
				}
				if got := FindPII(c.text, cats); len(got) != len(matches) {
					t.Fatalf("FindPII = %d matches, FindPIIScan %d", len(got), len(matches))
				}
			})
		}
	}
}

// TestFindPIIScanReportsAnExhaustedBudget: when the candidates outrun a
// budget before the text ends (more NPI-shaped matches than
// maxPHICandidates, more numeric runs than admissionNumericRunBudget) the
// scan reports itself incomplete, so the caller can refuse rather than
// read it as clean; a category the exhausted budget does not cover stays
// complete; text over MaxRawInputBytes is incomplete; and a rule that
// reaches its accepted cap is complete (what follows cannot change a
// decision).
func TestFindPIIScanReportsAnExhaustedBudget(t *testing.T) {
	npis := npiDecoys(maxPHICandidates + 1)
	if _, complete := FindPIIScan(npis, []string{PIICategoryNPI}); complete {
		t.Error("more NPI-shaped candidates than the budget: reported complete")
	}
	runs := numericDecoys(admissionNumericRunBudget + 1)
	if _, complete := FindPIIScan(runs, []string{PIICategoryCard}); complete {
		t.Error("more numeric runs than the budget: reported complete")
	}
	if _, complete := FindPIIScan(runs, []string{PIICategoryEmail}); !complete {
		t.Error("an email scan was marked incomplete by the numeric-run budget it does not use")
	}
	if _, complete := FindPIIScan(npiDecoys(100), []string{PIICategoryNPI}); !complete {
		t.Error("100 decoys, well within the budget: reported incomplete")
	}
	if _, complete := FindPIIScan(strings.Repeat("a", MaxRawInputBytes+1), nil); complete {
		t.Error("text over MaxRawInputBytes: reported complete")
	}
	var real strings.Builder
	for i := 0; i < maxPIIFindings; i++ {
		real.WriteString("provider NPI 1245319599 on the claim\n")
	}
	accepted := real.String() + npis
	matches, complete := FindPIIScan(accepted, []string{PIICategoryNPI})
	if !complete || len(matches) != maxPIIFindings {
		t.Errorf("a rule at its accepted cap: %d matches, complete %v; want %d, true", len(matches), complete, maxPIIFindings)
	}
}

// TestNumericRunsHotPathBound: the hot path's pre-pass still examines at
// most maxNumericRuns digit-bearing runs (§4.5); only the admission scan
// raises the bound, and a run with no digit is never a candidate.
func TestNumericRunsHotPathBound(t *testing.T) {
	text := numericDecoys(maxNumericRuns + 10)
	n := 0
	if !numericRuns(text, maxNumericRuns, func(int, int) { n++ }) || n != maxNumericRuns {
		t.Fatalf("yielded %d runs at the hot path bound, want %d and a truncation", n, maxNumericRuns)
	}
	n = 0
	if numericRuns(text, admissionNumericRunBudget, func(int, int) { n++ }) || n != maxNumericRuns+10 {
		t.Fatalf("yielded %d runs under the admission budget, want all %d", n, maxNumericRuns+10)
	}
	// A run with no digit (deep indentation) is not a candidate: it never
	// uses up the bound, so a real card after thousands of them is found.
	indent := strings.Repeat("            x\n", maxNumericRuns+10)
	n = 0
	if numericRuns(indent, maxNumericRuns, func(int, int) { n++ }) || n != 0 {
		t.Fatalf("digit-free runs: yielded %d, want none and no truncation", n)
	}
	text = indent + "card on file: 4532015112830366"
	if got := FindPII(text, []string{PIICategoryCard}); len(got) != 1 {
		t.Fatalf("a card after %d indented lines: %+v, want it found", maxNumericRuns+10, got)
	}
}
