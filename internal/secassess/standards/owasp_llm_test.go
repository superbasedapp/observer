package standards

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestLLMEditionsMatchOWASPFiles holds the two edition tables to OWASP's own
// documents: every entry's id and name must be the heading line of its file in
// the pinned repository. It runs only when OWASP_LLM_DIR names a clone of
// github.com/GenAI-Security-Project/GenAI-LLM-Top10 at LLMSource.Commit.
func TestLLMEditionsMatchOWASPFiles(t *testing.T) {
	dir := os.Getenv("OWASP_LLM_DIR")
	if dir == "" {
		t.Skip("OWASP_LLM_DIR is not set")
	}
	heading := regexp.MustCompile(`^## (LLM\d\d):(\d{4}) (.+)$`)
	for _, e := range LLMEditions {
		files, err := filepath.Glob(filepath.Join(dir, e.Folder, "LLM[01][0-9]_*.md"))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // G304: a path built from a folder the developer named, read by a test
			if err != nil {
				t.Fatal(err)
			}
			first, _, _ := strings.Cut(string(b), "\n")
			m := heading.FindStringSubmatch(strings.TrimSpace(first))
			if m == nil {
				continue
			}
			if m[2] != e.Year {
				t.Errorf("%s: heading year %s, edition %s", f, m[2], e.Year)
			}
			got[m[1]] = m[3]
		}
		if len(got) != 10 || len(e.Entries) != 10 {
			t.Fatalf("%s: %d headings in the files, %d entries in the table", e.Year, len(got), len(e.Entries))
		}
		for _, en := range e.Entries {
			if got[en.ID] != en.Name {
				t.Errorf("%s %s: table says %q, OWASP's file says %q", e.Year, en.ID, en.Name, got[en.ID])
			}
		}
	}
}

// TestLLMTranslateFollowsTheConcept holds the bridge between the editions: the
// same risk keeps its identity while its number moves.
func TestLLMTranslateFollowsTheConcept(t *testing.T) {
	for _, c := range []struct{ from, id, to, want string }{
		{LLM2025, "LLM06", LLM2026, "LLM03"}, // excessive agency moved up
		{LLM2025, "LLM07", LLM2026, "LLM08"}, // system prompt leakage became hidden context exposure
		{LLM2025, "LLM05", LLM2026, "LLM10"}, // improper output handling moved to the end
		{LLM2026, "LLM04", LLM2025, "LLM03"}, // supply chain
		{LLM2025, "LLM01", LLM2026, "LLM01"},
		{LLM2025, "LLM02", LLM2026, "LLM02"},
	} {
		if got, ok := LLMTranslate(c.from, c.id, c.to); !ok || got != c.want {
			t.Errorf("%s %s to %s = %q (%v), want %q", c.from, c.id, c.to, got, ok, c.want)
		}
	}
	if got := LLMLabel("", "LLM03"); got != "LLM03:2025" {
		t.Errorf("a record with no edition reads %q, want LLM03:2025", got)
	}
	if got := LLMLabel(LLM2026, "LLM03"); got != "LLM03:2026" {
		t.Errorf("LLMLabel 2026 = %q", got)
	}
}
