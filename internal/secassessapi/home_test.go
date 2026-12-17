package secassessapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHomeOfAndWords: the store's backend name maps to a closed home, anything
// else is not known, and each home has its own words (a file store is never
// called a keychain, an unknown place is never guessed).
func TestHomeOfAndWords(t *testing.T) {
	rows := []struct {
		backend string
		home    string
		words   string
		where   string
	}{
		{"keychain", HomeKeychain, "token held in the system keychain", "in the system keychain"},
		{"file", HomeFile, "token held in an owner-only file in Observer's data folder", "in an owner-only file in Observer's data folder"},
		{"memory", "", "token held outside this record", "outside this record"},
		{"unavailable", "", "token held outside this record", "outside this record"},
		{"", "", "token held outside this record", "outside this record"},
	}
	for _, r := range rows {
		t.Run(r.backend, func(t *testing.T) {
			home := HomeOf(r.backend)
			if home != r.home {
				t.Fatalf("HomeOf(%q) = %q, want %q", r.backend, home, r.home)
			}
			if got := HomeWords(home); got != r.words {
				t.Errorf("HomeWords = %q, want %q", got, r.words)
			}
			if got := HomeWhere(home); got != r.where {
				t.Errorf("HomeWhere = %q, want %q", got, r.where)
			}
			if ValidHome(home) != home {
				t.Errorf("a home that came from HomeOf is not valid: %q", home)
			}
		})
	}
	if ValidHome("keyring") != "" {
		t.Error("a word that is not a home must read as unknown")
	}
	if strings.Contains(HomeWords(HomeFile), "keychain") {
		t.Error("the file store's words must not say keychain")
	}
}

// TestHomeWordsAreTheWebsWords pins the Go sentences to the web table that
// prints them on the plan and the results (web/src/lib/secAssessApi.ts).
func TestHomeWordsAreTheWebsWords(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "secAssessApi.ts"))
	if err != nil {
		t.Skipf("the web source is not here: %v", err)
	}
	src := string(b)
	for _, h := range Homes() {
		if !strings.Contains(src, `"`+HomeWords(h)+`"`) {
			t.Errorf("web/src/lib/secAssessApi.ts does not hold %q for the %s home", HomeWords(h), h)
		}
	}
	if !strings.Contains(src, `"`+HomeWords("")+`"`) {
		t.Errorf("web/src/lib/secAssessApi.ts does not hold the unknown-home words %q", HomeWords(""))
	}
}
