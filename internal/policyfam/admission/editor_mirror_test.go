package admission

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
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

var (
	// criterionTypeUnionRE matches the CriterionType union declared in a file.
	criterionTypeUnionRE = regexp.MustCompile(`export type CriterionType = ([^;]+);`)
	// criterionTypeReexportRE matches a re-export of CriterionType from a
	// module under the app's "@/" alias (src/), e.g. web2's vocab.ts
	// re-exporting the one owner lib/criterionTypes.ts.
	criterionTypeReexportRE = regexp.MustCompile(`export \{[^}]*\btype CriterionType\b[^}]*\} from "@/([^"]+)";`)
)

// criterionTypeUnion returns the members of the CriterionType union an editor
// vocabulary file exposes: the union declared in the file itself, or, when
// the file re-exports it from "@/<module>", the union declared there (one
// level, resolved against the app's src/ directory, which holds file).
func criterionTypeUnion(t *testing.T, file, src string) string {
	t.Helper()
	if m := criterionTypeUnionRE.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	m := criterionTypeReexportRE.FindStringSubmatch(src)
	if m == nil {
		t.Fatal("no CriterionType union and no re-export of one")
	}
	srcDir := file
	for filepath.Base(srcDir) != "src" {
		next := filepath.Dir(srcDir)
		if next == srcDir {
			t.Fatalf("%s: no src/ directory to resolve @/%s against", file, m[1])
		}
		srcDir = next
	}
	owner := filepath.Join(srcDir, filepath.FromSlash(m[1])+".ts")
	raw, err := os.ReadFile(owner)
	if err != nil {
		t.Fatalf("CriterionType re-exported from @/%s: %v", m[1], err)
	}
	u := criterionTypeUnionRE.FindStringSubmatch(string(raw))
	if u == nil {
		t.Fatalf("%s: no CriterionType union", owner)
	}
	return u[1]
}

// TestCriterionTypeUnionFollowsReexport pins the resolver: an inline union
// is read where it is, and a re-export from "@/..." is followed to its owner
// (the shape web2's policyforms/vocab.ts took when lib/criterionTypes.ts
// became the one owner).
func TestCriterionTypeUnionFollowsReexport(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "pages", "forms"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "lib", "criterionTypes.ts"), []byte(`export type CriterionType = "pii" | "secrets";`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, src, want string }{
		{"inline union", `export type CriterionType = "custom" | "jailbreak";`, `"custom" | "jailbreak"`},
		{"re-export", `export { CRITERION_TYPES, type CriterionType } from "@/lib/criterionTypes";`, `"pii" | "secrets"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := criterionTypeUnion(t, filepath.Join(srcDir, "pages", "forms", "vocab.ts"), c.src); got != c.want {
				t.Errorf("union = %s, want %s", got, c.want)
			}
		})
	}
}

// TestEditorVocabMirrorsDetectorLists holds the editors' detector lists and
// criterion types equal to the Go vocabulary, so a policy an editor builds
// is one the compiler accepts and a policy the compiler accepts loads into
// the editor.
func TestEditorVocabMirrorsDetectorLists(t *testing.T) {
	for _, f := range editorVocabFiles {
		t.Run(filepath.Base(filepath.Dir(f))+"/"+filepath.Base(f), func(t *testing.T) {
			if strings.HasPrefix(f, "../../../web2/") {
				publictree.Skip(t, "web2/src/pages/policyforms/vocab.ts")
			}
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
			union := criterionTypeUnion(t, f, src)
			for _, typ := range []CriterionType{TypeValidUseCase, TypeDeniedTopics, TypeJailbreak, TypeCustom, TypePII, TypeSecrets} {
				if !strings.Contains(union, `"`+string(typ)+`"`) {
					t.Errorf("CriterionType lacks %q", typ)
				}
			}
		})
	}
}
