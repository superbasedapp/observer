// Package secaffectedsvc runs the affected-functions matcher
// (internal/secaffectedmatch) over a project after a dependency scan: for
// each open npm or PyPI finding whose advisory has a record in the signed
// affected-functions list, it reads the app's own source files (never the
// installed packages), follows their imports to the listed functions and
// returns one reach run per lockfile or manifest (secreach.SymbolRun,
// Source secreach.SourceAffectedFunctions) for the symbol store.
//
// It only ever raises a finding's order through secreach.ApplySymbol; it
// never closes, hides or lowers one, and it never runs, installs or imports
// any code. The parser is injected; the walk is the only I/O.
package secaffectedsvc
