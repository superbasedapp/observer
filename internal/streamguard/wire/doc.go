// Package wire decodes AI provider response bodies (server-sent event
// streams and non-streamed JSON bodies) into content parts, for the stream
// guard (internal/streamguard) and the gateway's decoded-text marker scan
// (aigateway.StreamMarkers). It also decodes a realtime session's server
// events, one compacted JSON event per line (FormatRealtime, named only by
// the gateway-internal RealtimeEventsContentType; realtime.go), where an
// audio delta is an empty delta on its transcript's part so a guard releases
// audio only under the transcript's verdict.
//
// It classifies every event as decoded content (a delta or snapshot of a
// text, refusal, reasoning or tool-call part), framing (an event it knows
// carries no content) or undecoded (everything else: an unknown event type,
// data that is not JSON, or a known event with a text-bearing field the
// decoder does not model). The decoders are a table keyed by wire, and a
// response's wire is recognized from the SHAPE of its first event or body,
// never from the provider's name. The per-wire event table is in the
// streamguard package documentation.
//
// The package is pure: no database/sql, net/http or fsnotify, and it must not
// import internal/aigateway (which imports it), pinned by imports_test.go.
package wire
