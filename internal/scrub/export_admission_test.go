package scrub

import (
	"reflect"
	"strings"
	"testing"
)

// admissionCorpus is a set of texts carrying every PII category and several
// secret types, plus the false-positive controls (a published test PAN, a
// value with no context word, a value inside a code fence).
func admissionCorpus(t *testing.T) []string {
	t.Helper()
	aadhaar := mustValidAadhaar(t, "23456789012")
	return []string{
		"card on file: 4532015112830366, thanks",
		"IBAN: GB29NWBK60161331926819 please",
		"SSN 245-11-1234 on file",
		"aadhaar number " + aadhaar,
		"call me on my phone (415) 555-2671 tomorrow",
		"phone +447911123456",
		"write to jane.doe@example.com",
		"my nino is AB123456C",
		"pan ABCPE1234F is mine",
		"```\ncard: 4532015112830366\n```",
		"value: 4242424242424242",
		"mixed: card 4532015112830366 and mail a@b.co and SSN 245-11-1234",
		`{"encrypted_content":"gAAAAAB4532015112830366xyz","note":"card 4532015112830366"}`,
		"token ghp_" + strings.Repeat("a1B2", 9) + " and Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
		"AKIA" + "IOSFODNN7REALKEY plus email x@y.io",
		"nothing sensitive here",
	}
}

func piiDetectorSet() map[string]bool {
	set := map[string]bool{}
	for _, c := range piiCategories {
		for _, d := range c.detectors {
			set[d] = true
		}
	}
	return set
}

// TestFindPIIMatchesScrubDetectors proves the export surface finds exactly
// the PII spans the internal detection table finds (DetectPromptFindings
// over the same detectors, code suppression off), mapped onto categories.
func TestFindPIIMatchesScrubDetectors(t *testing.T) {
	categoryOf := map[string]string{}
	for _, c := range piiCategories {
		for _, d := range c.detectors {
			categoryOf[d] = c.category
		}
	}
	for _, text := range admissionCorpus(t) {
		findings, _ := DetectPromptFindings(text, PromptDetectOptions{ActiveDetectors: piiDetectorSet()})
		var want []PIIMatch
		shielded, _ := shieldFernetEncryptedContent(text)
		for _, f := range findings {
			if f.Class != ClassPII {
				continue
			}
			if shielded != text {
				// Spans differ only after the shielded value; the corpus
				// row with a shield checks spans separately below.
				continue
			}
			want = append(want, PIIMatch{Category: categoryOf[f.Type], Start: f.Start, End: f.End})
		}
		got := FindPII(text, nil)
		if shielded != text {
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("FindPII(%q) = %+v, want %+v", text, got, want)
		}
	}
}

// TestFindPIICategoriesAndSpans pins the category mapping, the span slicing
// and the filter.
func TestFindPIICategoriesAndSpans(t *testing.T) {
	text := "mixed: card 4532015112830366 and mail a@b.co and SSN 245-11-1234"
	got := FindPII(text, nil)
	var cats, vals []string
	for _, m := range got {
		cats = append(cats, m.Category)
		vals = append(vals, text[m.Start:m.End])
	}
	if want := []string{"card", "email", "ssn"}; !reflect.DeepEqual(cats, want) {
		t.Fatalf("categories = %v, want %v", cats, want)
	}
	if want := []string{"4532015112830366", "a@b.co", "245-11-1234"}; !reflect.DeepEqual(vals, want) {
		t.Fatalf("values = %v, want %v", vals, want)
	}
	only := FindPII(text, []string{PIICategoryEmail})
	if len(only) != 1 || only[0].Category != "email" {
		t.Fatalf("email-only filter = %+v", only)
	}
	if m := FindPII(text, []string{"no-such-category"}); m != nil {
		t.Fatalf("unknown category matched %+v", m)
	}
	// Code suppression is off for admission: a fenced card still counts.
	if m := FindPII("```\ncard: 4532015112830366\n```", nil); len(m) != 1 {
		t.Fatalf("fenced card = %+v, want one match", m)
	}
	// Published test values stay suppressed.
	if m := FindPII("value: 4242424242424242", nil); m != nil {
		t.Fatalf("test PAN matched %+v", m)
	}
}

// TestFindPIISpansSurviveShielding proves a span after a shielded
// encrypted_content value points at the caller's own text, and a value
// inside the shielded region is never reported.
func TestFindPIISpansSurviveShielding(t *testing.T) {
	text := `{"encrypted_content":"gAAAAAB4532015112830366xyz","note":"card 4532015112830366"}`
	got := FindPII(text, []string{PIICategoryCard})
	if len(got) != 1 {
		t.Fatalf("got %+v, want one card", got)
	}
	if v := text[got[0].Start:got[0].End]; v != "4532015112830366" {
		t.Fatalf("span slices %q", v)
	}
	if got[0].Start < strings.Index(text, `"note"`) {
		t.Fatalf("span %d points inside the shielded value", got[0].Start)
	}
}

// TestFindSecretsMatchesScrubDetectors proves FindSecrets finds exactly the
// certain secret findings DetectSecrets finds, entropy excluded.
func TestFindSecretsMatchesScrubDetectors(t *testing.T) {
	for _, text := range admissionCorpus(t) {
		if shielded, _ := shieldFernetEncryptedContent(text); shielded != text {
			continue
		}
		var want []SecretMatch
		for _, f := range DetectSecrets(text) {
			if f.Type == "entropy" {
				continue
			}
			want = append(want, SecretMatch{Type: f.Type, Start: f.Start, End: f.End})
		}
		if got := FindSecrets(text, nil); !reflect.DeepEqual(got, want) {
			t.Errorf("FindSecrets(%q) = %+v, want %+v", text, got, want)
		}
	}
}

func TestSecretTypesAndCategories(t *testing.T) {
	types := SecretTypes()
	if len(types) != 17 {
		t.Fatalf("SecretTypes() has %d rows, want the 17 typed secret detectors: %v", len(types), types)
	}
	for _, ty := range types {
		if !IsSecretType(ty) {
			t.Errorf("IsSecretType(%q) = false", ty)
		}
		if class, ok := DetectorClass(ty); !ok || class != ClassSecret {
			t.Errorf("%q class = %q", ty, class)
		}
	}
	if IsSecretType("entropy") || IsSecretType("email") {
		t.Fatal("entropy or a PII row counted as a secret type")
	}
	if want := []string{"card", "iban", "ssn", "aadhaar", "phone", "email", "nino", "pan", "npi", "dea", "mrn", "date_of_service"}; !reflect.DeepEqual(PIICategories(), want) {
		t.Fatalf("PIICategories() = %v", PIICategories())
	}
	for _, c := range piiCategories {
		for _, d := range c.detectors {
			if class, ok := DetectorClass(d); !ok || class != ClassPII {
				t.Errorf("category %q names %q, class %q", c.category, d, class)
			}
		}
	}
}

// TestFindPIIPHIRules pins the PHI rule table: checksum, context word and
// the category filter.
func TestFindPIIPHIRules(t *testing.T) {
	tests := []struct {
		name, text, want string
	}{
		{"npi with context", "provider NPI 1245319599 on the claim", "npi"},
		{"npi bad check digit", "provider NPI 1245319598 on the claim", ""},
		{"npi without context", "reference 1245319599 for the claim", ""},
		{"dea with context", "prescriber DEA number AB1234563", "dea"},
		{"dea bad checksum", "prescriber DEA number AB1234564", ""},
		{"dea without context", "the code AB1234563 is printed", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FindPII(tc.text, nil)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("FindPII(%q) = %+v, want none", tc.text, got)
				}
				return
			}
			if len(got) != 1 || got[0].Category != tc.want {
				t.Fatalf("FindPII(%q) = %+v, want one %s", tc.text, got, tc.want)
			}
			if v := tc.text[got[0].Start:got[0].End]; !npiValid(v) && !deaValid(v) {
				t.Fatalf("span slices %q", v)
			}
		})
	}
	if got := FindPII("provider NPI 1245319599", []string{PIICategoryCard}); len(got) != 0 {
		t.Fatalf("card-only filter found PHI %+v", got)
	}
	mixed := "card 4532015112830366, provider NPI 1245319599"
	got := FindPII(mixed, nil)
	if len(got) != 2 || got[0].Category != "card" || got[1].Category != "npi" {
		t.Fatalf("mixed = %+v", got)
	}
}
