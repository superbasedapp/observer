//go:build !sbo_omit_security && !sbo_omit_security_deps && sbo_omit_codeintel

package main

import (
	"github.com/marmutapp/superbased-observer/internal/secaffectedsvc"
	"github.com/marmutapp/superbased-observer/internal/secreach"
)

// security_affected_parser_omit.go stands in for
// security_affected_parser.go in a build without code intelligence (-tags
// sbo_omit_codeintel): the parser and its grammars are not linked, so
// every npm and PyPI finding with a function list reads "not checked: the
// parser is not part of this build". The finding itself is unchanged.

// affectedParse has no parser in this build.
func affectedParse() (secaffectedsvc.Parser, secreach.Reason) {
	return nil, secreach.ReasonNotInBuild
}
