package admission

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// editorVocabFiles are the two policy editors' vocabulary files (review
// F-18): the org dashboard's and the node dashboard's.
var editorVocabFiles = []string{
	"../../../web2/src/pages/policyforms/vocab.ts",
	"../../../web/src/pages/policies/types.ts",
}

// tsStringList returns the string literals of `export const <name> = [...]`.
func tsStringList(t *testing.T, src, name string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?s)export const ` + name + `(?::[^=]+)?\s*=\s*\[(.*?)\]`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("no %s list", name)
	}
	var out []string
	for _, lit := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(m[1], -1) {
		out = append(out, lit[1])
	}
	return out
}

// TestEditorVocabMirrorsDetectorLists holds the editors' detector lists and
// criterion types equal to the Go vocabulary, so a policy an editor builds
// is one the compiler accepts and a policy the compiler accepts loads into
// the editor.
func TestEditorVocabMirrorsDetectorLists(t *testing.T) {
	for _, f := range editorVocabFiles {
		t.Run(filepath.Base(filepath.Dir(f))+"/"+filepath.Base(f), func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			if got, want := strings.Join(tsStringList(t, src, "PII_CATEGORIES"), ","), strings.Join(scrub.PIICategories(), ","); got != want {
				t.Errorf("PII_CATEGORIES = %s, want %s", got, want)
			}
			if got, want := strings.Join(tsStringList(t, src, "SECRET_TYPES"), ","), strings.Join(scrub.SecretTypes(), ","); got != want {
				t.Errorf("SECRET_TYPES = %s, want %s", got, want)
			}
			if got := strings.Join(tsStringList(t, src, "DETECTOR_ACTIONS"), ","); got != ",deny,mask,redact" {
				t.Errorf("DETECTOR_ACTIONS = %s", got)
			}
			union := regexp.MustCompile(`export type CriterionType = ([^;]+);`).FindStringSubmatch(src)
			if union == nil {
				t.Fatal("no CriterionType union")
			}
			for _, typ := range []CriterionType{TypeValidUseCase, TypeDeniedTopics, TypeJailbreak, TypeCustom, TypePII, TypeSecrets} {
				if !strings.Contains(union[1], `"`+string(typ)+`"`) {
					t.Errorf("CriterionType lacks %q", typ)
				}
			}
		})
	}
}
