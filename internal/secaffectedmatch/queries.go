package secaffectedmatch

import (
	"path"
	"strings"
)

// jsExtra is what the matcher needs from a JavaScript or TypeScript parse
// beyond the indexer's query: `new X()` as a call, re-exports
// (`export ... from`) and dynamic `import()` as import sites.
const jsExtra = `(new_expression constructor: (identifier) @name) @reference.call
(new_expression constructor: (member_expression property: (property_identifier) @name)) @reference.call
(export_statement source: (string) @_import.path)
(call_expression function: (import) arguments: (arguments (string) @_import.path))`

// tsExtra adds what the TypeScript query lacks: require() and
// `import x = require()`.
const tsExtra = jsExtra + `
(call_expression function: (identifier) @_req arguments: (arguments (string) @_import.path) (#eq? @_req "require"))
(import_require_clause source: (string) @_import.path)`

// ExtraQueries are the matcher's extra tree-sitter queries by grammar,
// handed to the parser by internal/secaffectedparse.
var ExtraQueries = map[string]string{
	GrammarJavaScript: jsExtra,
	GrammarJSX:        jsExtra,
	GrammarTypeScript: tsExtra,
	GrammarTSX:        tsExtra,
}

// extLangs is the file extension table (one row per extension).
var extLangs = []struct {
	ext     string
	lang    Lang
	grammar string
}{
	{".js", JS, GrammarJavaScript},
	{".mjs", JS, GrammarJavaScript},
	{".cjs", JS, GrammarJavaScript},
	{".jsx", JS, GrammarJSX},
	{".ts", JS, GrammarTypeScript},
	{".mts", JS, GrammarTypeScript},
	{".cts", JS, GrammarTypeScript},
	{".tsx", JS, GrammarTSX},
	{".py", Python, GrammarPython},
}

// LangOf returns a file's language and the parser grammar for it, by
// extension. Type declarations (.d.ts) and minified files are not app code.
func LangOf(rel string) (Lang, string, bool) {
	base := path.Base(rel)
	if strings.HasSuffix(base, ".d.ts") || strings.HasSuffix(base, ".d.mts") || strings.HasSuffix(base, ".d.cts") ||
		strings.Contains(base, ".min.") {
		return "", "", false
	}
	ext := path.Ext(base)
	for _, row := range extLangs {
		if row.ext == ext {
			return row.lang, row.grammar, true
		}
	}
	return "", "", false
}
