// Package secaffectedparse is the one bridge between the affected-functions
// matcher (internal/secaffectedmatch) and the code-intelligence parser
// (internal/codeintel/parse/treesitter, the wazero tree-sitter runtime). It
// builds the parser with the matcher's extra queries and copies each parse
// into the matcher's own shape (secaffectedmatch.Parsed).
//
// Only cmd/observer's security_affected_parser.go imports it, and that
// file carries !sbo_omit_codeintel: a build without code intelligence
// leaves this package, the parser and the grammars out of the binary, and
// its twin (security_affected_parser_omit.go) makes the node answer
// "not checked: the parser is not part of this build" (security gap
// closure S6; the component fence in tests/invariant).
package secaffectedparse
