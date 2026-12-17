package secaffectedparse

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/codeintel"
	"github.com/marmutapp/superbased-observer/internal/codeintel/parse"
	"github.com/marmutapp/superbased-observer/internal/codeintel/parse/treesitter"
	"github.com/marmutapp/superbased-observer/internal/secaffectedmatch"
)

// Parser parses app files for the matcher.
type Parser struct {
	p parse.Parser
}

// New builds the tree-sitter parser with secaffectedmatch.ExtraQueries. It
// returns nil when no grammar could load. A grammar that did not load
// fails its own files' parse, which marks the run incomplete; the others
// still answer.
func New() *Parser {
	extra := make(map[codeintel.Language]string, len(secaffectedmatch.ExtraQueries))
	for g, q := range secaffectedmatch.ExtraQueries {
		extra[codeintel.Language(g)] = q
	}
	p, _ := treesitter.NewWithQueries(extra)
	if p == nil {
		return nil
	}
	return &Parser{p: p}
}

// Parse parses one file with the named grammar (secaffectedmatch.LangOf).
func (x *Parser) Parse(ctx context.Context, src []byte, grammar, path string) (secaffectedmatch.Parsed, error) {
	res, err := x.p.Parse(ctx, src, codeintel.Language(grammar), path)
	if err != nil {
		return secaffectedmatch.Parsed{}, err
	}
	return Convert(res), nil
}

// Convert copies what the matcher reads out of a parse.
func Convert(res codeintel.ParseResult) secaffectedmatch.Parsed {
	out := secaffectedmatch.Parsed{
		Nodes:   make([]secaffectedmatch.Node, 0, len(res.Nodes)),
		Imports: make([]secaffectedmatch.Import, 0, len(res.Imports)),
		Calls:   make([]secaffectedmatch.Call, 0, len(res.Calls)),
	}
	for _, n := range res.Nodes {
		out.Nodes = append(out.Nodes, secaffectedmatch.Node{Kind: n.Kind, Name: n.Name, Signature: n.Signature, StartByte: n.StartByte, EndByte: n.EndByte})
	}
	for _, im := range res.Imports {
		out.Imports = append(out.Imports, secaffectedmatch.Import{Path: im.Path, StartByte: im.StartByte})
	}
	for _, c := range res.Calls {
		out.Calls = append(out.Calls, secaffectedmatch.Call{Name: c.Name, Enclosing: c.Enclosing, StartLine: c.StartLine, StartByte: c.StartByte})
	}
	return out
}
