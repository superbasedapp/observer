// Package streamend is how a guarded event stream ends when an output guard
// blocks it after part of the answer already went out (E2E-14): the error
// event of each streamed wire, which that wire's SDKs raise instead of
// rendering an answer that simply stopped, and the SSE event boundary a
// relay releases up to, so the error event never follows half an event.
//
// It is the one owner of both for the two relays that run the S-2 response
// guard: the org AI gateway (internal/aigateway/gwhttp guardrelay.go) and
// the node's local app lane (internal/proxy outputguard.go). It is pure
// (no I/O, no HTTP) and imports neither side, so each relay keeps its own
// import fence (tests/invariant/aigateway_boundary_test.go).
package streamend
