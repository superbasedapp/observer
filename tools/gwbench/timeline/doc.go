// Package timeline parses a gateway's streamed (SSE) or whole (JSON) response
// into a per-request timeline: first byte, first token, every content-chunk
// gap, end, and the usage the provider reported.
//
// "First token" is the first event that carries a non-empty content delta
// (text, or tool-call argument text). Heartbeats (SSE comments, Anthropic
// ping, a role-only or empty delta) and metadata events never count
// (benchmark plan section 5.1). Classification is a rule table per wire
// dialect, walked top-down (classify.go).
package timeline
