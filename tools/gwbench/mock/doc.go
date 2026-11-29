// Package mock is gwbench's deterministic upstream. It speaks OpenAI chat
// completions (JSON and SSE), the OpenAI Responses API (JSON and SSE) and
// Anthropic messages (JSON and SSE), on any path that ends in the endpoint's
// own suffix, so every gateway can point a provider base URL at it.
//
// Everything is configurable and reproducible: first-byte delay, chunk count
// and interval, jitter, payload padding, exact usage values, heartbeats before
// the first token, injected 429 / 5xx / connection-reset rates, a protected
// marker split across N SSE events (the hold-back leak test), and a
// slow-consumer mode that reads the request body at a fixed rate. Random
// choices are a hash of the request id, never a clock, so a rerun of the same
// ids makes the same choices.
//
// The mock records every request's server-side receipt time, id, model,
// stream flag, body size and the usage it returned, served as JSON lines at
// GET /_gwbench/log. The budget test joins that log to the gateway's ledger.
package mock
