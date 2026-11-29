// Package redactbody applies an admission redaction to the request body the
// AI gateway forwards (lane W2-GUARD-WIRE, scope 4, ruling L-209 3).
//
// The app admission gate (internal/orgserver/appadmit) decides a redaction
// over the admission view of a request (internal/promptturn.AdmissionView:
// the units the judge reads and the tool results the policy scans). It
// resolves the engine's result onto that view as a Plan: for each changed
// unit or tool result, the byte spans to replace and their replacements,
// never the text they replace. The gate puts the Plan in a Stash keyed by
// (org, request instance id): the id the gateway mints for one HTTP request,
// never the client's request id (merge row W2M-64, L-237). The gateway's S-8
// request transformer (internal/aigateway/gwext, the redact extension) takes
// it once and calls Apply on the body it is about to forward, and refuses
// the request when admission held a plan it cannot find.
//
// # How Apply maps a view text back to the body
//
// A view text is one or more JSON string values of the body joined by "\n"
// (promptturn's text joiner): a user message's text parts, a document's
// title, context and data, a tool result's text blocks. Apply re-derives the
// view from the body, finds for each changed text the string values it is
// joined from, rewrites each span inside the value it falls in (a span that
// crosses two values cannot be applied exactly and fails), re-encodes those
// values as JSON strings in place (every other byte of the body is kept),
// and then re-derives the view from the rewritten body and checks that it
// is exactly the redacted view: every changed text redacted, every other
// text unchanged, nothing newly unaccounted. A body it cannot map, or whose
// rewrite does not verify, is an error: the caller refuses the request, so
// unredacted content is never forwarded when a redaction was decided.
//
// # Content rule (HGW-8)
//
// A Plan carries replacement text only (a "[REDACTED:<category>]" marker or
// a masked form), never the original matched text, and its fmt and slog
// forms print counts only. The Stash is in memory, bounded in entries and
// age, each entry consumed once; it is never logged or persisted.
//
// # Imports
//
// Pure: no database/sql, net/http or fsnotify (imports_test.go).
package redactbody
