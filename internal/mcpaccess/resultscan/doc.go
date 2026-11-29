// Package resultscan scans an MCP tool result with the scrub detector
// library and keeps the per-session taint state the PDP reads (lane
// W2-MCPARGS, gap row C2).
//
// Scan applies one grant's mcpaccess.ResultScan rule to a result body:
// internal/scrub FindPIIScan / FindSecrets over the bytes, bounded in size
// (Limits.MaxBytes) and time (Limits.Timeout). A match releases the result
// (taint), rewrites each matched span to a marker (redact), or withholds it
// (block); every match also taints the session with the matched detector
// names and their families. A scan that could not run in full (oversize,
// timeout, a candidate budget exhausted) is never read as clean: the
// skipTable row for the rule's action decides, and every skip that releases
// the result is marked NotEnforced (the W1R-27 rule).
//
// TaintStore is the bounded, content-free session taint state: at most
// MaxSessions sessions, least recently touched evicted first, each holding
// only names from mcpaccess.TaintNames (anything else is dropped at Record),
// with an idle TTL. It is in-process state with one owner (the front or the
// relay that constructs it); nothing is persisted.
//
// Pure: no database/sql, net/http or fsnotify (imports_test.go).
package resultscan
