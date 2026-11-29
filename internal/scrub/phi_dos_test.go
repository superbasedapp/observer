package scrub

import (
	"strings"
	"testing"
)

// TestDateOfServiceRule pins the date-of-service rule (M40): one of the
// written shapes, a real calendar date (leap years, years 1900-2100) and a
// required encounter context word; spans exact.
func TestDateOfServiceRule(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"mm/dd/yyyy", "Date of service: 03/14/2024 billed", "03/14/2024"},
		{"m/d/yy", "DOS 3/4/24 per the claim", "3/4/24"},
		{"iso leap day", "seen on 2024-02-29 in clinic", "2024-02-29"},
		{"mon d, yyyy", "admitted Jan 5, 2024 via the ER", "Jan 5, 2024"},
		{"month d yyyy", "discharged January 15 2024 home", "January 15 2024"},
		{"abbrev with period", "visit date Sept. 3, 2023", "Sept. 3, 2023"},
		{"upper case month", "ENCOUNTER DATE MAR 9, 2022", "MAR 9, 2022"},
		{"two digit year 2000 is leap", "DOS 2/29/00", "2/29/00"},
		{"two digit year pivot to 1900s", "date of visit 12/31/99", "12/31/99"},
		{"service date", "service date 2023-11-30", "2023-11-30"},
		{"admission date", "admission date 07/04/2021", "07/04/2021"},
		{"no context", "the meeting is on 03/14/2024", ""},
		{"date of birth is not service", "date of birth 03/14/1980", ""},
		{"windows is not dos", "windows 03/14/2024 update", ""},
		{"dosage is not dos", "dosage 03/14/2024 changed", ""},
		{"feb 30", "date of service 02/30/2024", ""},
		{"non-leap feb 29", "date of service 2023-02-29", ""},
		{"1900 is not leap", "date of service 1900-02-29", ""},
		{"month 13", "date of service 13/01/2024", ""},
		{"day 32", "date of service 01/32/2024", ""},
		{"year before 1900", "date of service 01/01/1899", ""},
		{"year after 2100", "date of service 2101-01-01", ""},
		{"day zero", "date of service Jan 0, 2024", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := phiOne(t, c.text, PIICategoryDateOfService)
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
	if got := phiOne(t, "the report is dated 03/14/2024 billed", PIICategoryDateOfService); len(got) != 0 {
		t.Fatalf("value without context matched: %v", got)
	}
	// Lead ruling L-226 (W2M-32): unfiltered (an empty category list), the
	// date of service is not matched; named, it is found by category.
	if all := FindPII("Date of service: 03/14/2024 billed", nil); len(all) != 0 {
		t.Fatalf("unfiltered = %+v, want none", all)
	}
	named := FindPII("Date of service: 03/14/2024 billed", []string{PIICategoryNPI, PIICategoryDateOfService})
	if len(named) != 1 || named[0].Category != PIICategoryDateOfService {
		t.Fatalf("named = %+v", named)
	}

	// Validation before the cap (W1R-4): more than maxPIIFindings decoys
	// that fail validation (with context) or context (a real date) come
	// before one real date of service, and the real one is still found.
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString("dos 02/30/2024\n")
	}
	b.WriteString(filler)
	for i := 0; i < 100; i++ {
		b.WriteString("meeting 03/14/2024\n")
	}
	b.WriteString(filler)
	b.WriteString("Date of service: 05/06/2024 billed")
	text := b.String()
	if got := phiOne(t, text, PIICategoryDateOfService); len(got) != 1 || got[0] != "05/06/2024" {
		t.Fatalf("after 200 decoys: %v, want [05/06/2024]", got)
	}

	// A candidate budget overrun reports the scan incomplete.
	over := strings.Repeat("x 03/14/2024\n", maxPHICandidates+1)
	if _, complete := FindPIIScan(over, []string{PIICategoryDateOfService}); complete {
		t.Fatal("more date-shaped candidates than maxPHICandidates: reported complete")
	}
}
