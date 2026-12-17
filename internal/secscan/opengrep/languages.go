package opengrep

import (
	"path"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secrulepack"
)

// languageExts are the file extensions Opengrep 2.1.0 reads as each pack
// language. Measured on 2026-12-15 (lane S2a review): one file of each
// candidate extension, one rule per language, and only the extensions in
// paths.scanned are listed (.php3, .inc, .erb, .vue, .gemspec and a bare
// Rakefile were not read). A pull request check gives Opengrep exactly
// these files, so a file in another format is never counted as a gap.
var languageExts = map[string][]string{
	"go":         {".go"},
	"javascript": {".js", ".jsx", ".mjs", ".cjs"},
	"typescript": {".ts", ".tsx", ".mts", ".cts"},
	"python":     {".py", ".pyi"},
	"java":       {".java"},
	"csharp":     {".cs"},
	"ruby":       {".rb"},
	"php":        {".php", ".phtml", ".tpl"},
	"kotlin":     {".kt", ".kts", ".ktm"},
}

// PackExtensions returns the extensions of every language the pack's
// rules target (lowercase, with the dot).
func PackExtensions(p *secrulepack.Pack) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	for _, r := range p.Manifest.Rules {
		for _, l := range r.Languages {
			for _, e := range languageExts[l] {
				out[e] = true
			}
		}
	}
	return out
}

// ReadsExtension reports whether a project file (relative, slash
// separated) has one of exts' extensions.
func ReadsExtension(rel string, exts map[string]bool) bool {
	return exts[strings.ToLower(path.Ext(rel))]
}

// CoreMaxTargetBytes is the largest file the core pass reads: the
// --max-target-bytes value in FlagsAlways. A larger file is never read.
func CoreMaxTargetBytes() int64 {
	for i := 0; i+1 < len(FlagsAlways); i++ {
		if FlagsAlways[i] == "--max-target-bytes" {
			if n, err := strconv.ParseInt(FlagsAlways[i+1], 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}
