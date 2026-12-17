package secaffectedparse

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/codeintel"
	"github.com/marmutapp/superbased-observer/internal/codeintel/parse"
	"github.com/marmutapp/superbased-observer/internal/secaffectedmatch"
)

// TestGrammarNames pins the matcher's grammar names to the parser's: the
// matcher may not import the parser, so the names are its own copy.
func TestGrammarNames(t *testing.T) {
	for _, row := range []struct {
		matcher string
		parser  codeintel.Language
	}{
		{secaffectedmatch.GrammarJavaScript, parse.LangJavaScript},
		{secaffectedmatch.GrammarJSX, parse.LangJSX},
		{secaffectedmatch.GrammarTypeScript, parse.LangTypeScript},
		{secaffectedmatch.GrammarTSX, parse.LangTSX},
		{secaffectedmatch.GrammarPython, parse.LangPython},
	} {
		if codeintel.Language(row.matcher) != row.parser {
			t.Errorf("matcher grammar %q, parser language %q", row.matcher, row.parser)
		}
	}
}
