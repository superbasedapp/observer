//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_codeintel

package main

import (
	"sync"

	"github.com/marmutapp/superbased-observer/internal/secaffectedparse"
	"github.com/marmutapp/superbased-observer/internal/secaffectedsvc"
	"github.com/marmutapp/superbased-observer/internal/secreach"
)

// security_affected_parser.go gives the affected-functions matcher its
// parser: the code-intelligence tree-sitter backend through
// internal/secaffectedparse. It is the only file that links the parser
// into the matcher's path; its twin security_affected_parser_omit.go
// stands in for it in a build without code intelligence.

// The process's one parser with the matcher's queries; nil when no
// grammar could load.
var (
	affectedParserOnce sync.Once
	affectedParser     *secaffectedparse.Parser
)

// affectedParse returns the parser, or nil and why there is none.
func affectedParse() (secaffectedsvc.Parser, secreach.Reason) {
	affectedParserOnce.Do(func() { affectedParser = secaffectedparse.New() })
	if affectedParser == nil {
		return nil, secreach.ReasonParserUnavailable
	}
	return affectedParser, ""
}
