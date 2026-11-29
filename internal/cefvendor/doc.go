// Package cefvendor holds the one CEF device vendor every superbased CEF
// export writes in its header (CEF:0|<vendor>|<product>|...): the org audit
// export (internal/orgserver/auditexport), the org security evidence export
// (internal/orgserver/secexport) and the node guard export
// (internal/guard/export). It is the lowercase brand "superbased" (e2e finding
// m4). Each export keeps its own product field.
//
// It is a leaf of constants only: it imports nothing, so the pure, import-
// pinned export packages can share it without widening what they reach.
package cefvendor
