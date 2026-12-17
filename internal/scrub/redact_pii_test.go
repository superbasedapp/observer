package scrub

import (
	"fmt"
	"strings"
	"testing"
)

// TestRedactPII pins the storage-side PII redactor: one case per category it
// redacts by default, the clean and filtered cases, and the fail-closed cases.
func TestRedactPII(t *testing.T) {
	cases := []struct {
		name       string
		text       string
		categories []string
		want       string
		wantOK     bool
	}{
		{"card", "card on file: 4532015112830366, thanks", nil, "card on file: [REDACTED:card], thanks", true},
		{"email", "write to jane.doe@example.com today", nil, "write to [REDACTED:email] today", true},
		{"phone e164", "phone +447911123456", nil, "phone [REDACTED:phone]", true},
		{"ssn", "SSN 245-11-1234 on file", nil, "SSN [REDACTED:ssn] on file", true},
		{"iban", "IBAN: GB29NWBK60161331926819 please", nil, "IBAN: [REDACTED:iban] please", true},
		{"nino with context", "my nino is AB123456C", nil, "my nino is [REDACTED:nino]", true},
		{"npi with context", "provider NPI 1245319599", nil, "provider NPI [REDACTED:npi]", true},
		{"several kinds", "card 4532015112830366 and mail a@b.co", nil, "card [REDACTED:card] and mail [REDACTED:email]", true},
		{"nothing to redact", "nothing sensitive here", nil, "nothing sensitive here", true},
		{"published test card kept", "value: 4242424242424242", nil, "value: 4242424242424242", true},
		{"category filter", "card 4532015112830366 and mail a@b.co", []string{PIICategoryEmail}, "card 4532015112830366 and mail [REDACTED:email]", true},
		{"secrets are not this redactor's", "token ghp_" + strings.Repeat("a1B2", 9), nil, "token ghp_" + strings.Repeat("a1B2", 9), true},
		{"over the scan bound fails closed", strings.Repeat("a", MaxRawInputBytes+1), nil, "", false},
		{"numeric budget exhausted fails closed", strings.Repeat("123456789 x ", admissionNumericRunBudget+1), nil, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := RedactPII(tc.text, tc.categories)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if got != tc.want {
				t.Fatalf("RedactPII = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRedactPIIPastTheCap: more values of one kind than one scan accepts
// (maxPIIFindings) are all redacted, by a further pass over the rewritten text.
func TestRedactPIIPastTheCap(t *testing.T) {
	var b strings.Builder
	n := maxPIIFindings*2 + 5
	for i := range n {
		fmt.Fprintf(&b, "user%d@example.com ", i)
	}
	got, ok := RedactPII(b.String(), nil)
	if !ok {
		t.Fatal("ok = false for a text the rounds can finish")
	}
	if strings.Contains(got, "@example.com") {
		t.Fatalf("an email survived past the per-scan cap: %q", got)
	}
	if c := strings.Count(got, RedactPIIMarker(PIICategoryEmail)); c != n {
		t.Fatalf("markers = %d, want %d", c, n)
	}
}

// TestApplyPIIRedactionsJoinsOverlaps: overlapping spans become one
// redaction, so no byte of either survives; an out-of-range span is ignored.
func TestApplyPIIRedactionsJoinsOverlaps(t *testing.T) {
	text := "0123456789abcdef"
	got := applyPIIRedactions(text, []PIIMatch{
		{Category: "card", Start: 2, End: 6},
		{Category: "npi", Start: 4, End: 9},
		{Category: "email", Start: 12, End: 14},
		{Category: "bad", Start: 15, End: 99},
	})
	if want := "01[REDACTED:card]9ab[REDACTED:email]ef"; got != want {
		t.Fatalf("applyPIIRedactions = %q, want %q", got, want)
	}
}
