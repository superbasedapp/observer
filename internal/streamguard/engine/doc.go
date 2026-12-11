// Package engine is the pure output-guard core shared by the AI gateway's
// seam S-2 (internal/streamguard adapts it to aigateway.ResponseGuard) and
// the node's /up app-lane guard (cmd/observer adapts it to the proxy's
// OutputGuard). It turns provider response bytes (an SSE stream or a JSON
// body) into decoded content parts (internal/streamguard/wire), asks a
// Checker about them, and decides, per hold-back mode, which upstream bytes
// may be released to the client.
//
// It has its own plain types (Mode, Verdict, Meta, Stream), whose string
// values are the gateway seam's, and imports no internal/aigateway package:
// the node binary links it without the gateway (imports_test.go). It does no
// I/O. The contract clauses C1-C8 named below are the S-2 contract
// (internal/aigateway/seams.go); the node's relay honours the same ones.
//
// # Hold-back modes (modeRules)
//
//	| Mode          | Behaviour                                                        |
//	|---------------|------------------------------------------------------------------|
//	| pass          | Observe only; every chunk is released as it arrives. A part is   |
//	|               | checked when it completes; an abort stops the rest (including    |
//	|               | the chunk that completed the part).                              |
//	| hold_chars:N  | A text, refusal or reasoning part's text is released up to N     |
//	|               | characters (runes) behind its newest checked text. Each time new |
//	|               | text arrives the new text is checked with the N+256              |
//	|               | (HoldCharsLookback) characters before it; the part is checked    |
//	|               | whole once it completes. A tool call is released only complete   |
//	|               | and checked (as part_complete).                                  |
//	| part_complete | A part is released only when it is complete and checked.         |
//	| buffer_all    | Nothing is released before Close; then every part is checked.    |
//
// In every mode but pass an undecoded event is held until a verdict covers
// every part that preceded it AND its own decoded strings (wire.Text) pass a
// CheckText with PartRef.Type wire.PartUndecoded; it is dropped if the
// stream aborts. It is never passed unchecked (contract C7). Undecoded events
// are checked as one running text per (event name, JSON path): the text an
// event is checked with also carries, for each of its string values that
// continues an earlier undecoded event's value at the same path, that path's
// running text (the last 4 KiB of it), so a marker split across two
// undecoded events is caught on the second. Each undecoded event increments
// GuardVerdict.Undecoded; in pass it is passed and counted.
//
// Released bytes keep upstream order: the guard releases a prefix of its
// queue, so a usage-only or framing event after held content waits behind
// it (contract C8). Settle reads usage from the upstream bytes (W1-CORE-WIRE),
// so holding never changes the ledger. In a holding mode an event stream's
// lead (its framing events before any content: response.created,
// message_start, ping) waits for the first content-bearing event that may go
// out, and goes out with it, or at Close for an answer with no content
// (leadHeld, E2E-14): a block on the first content part then leaves nothing
// released, so the relay can still refuse the response (C2). The price is
// time to first byte: nothing of a holding stream goes out until its first
// content passed, however long the upstream thinks first (the relay's C1
// note).
//
// An event released unchanged goes out as its exact upstream bytes. A
// redacted part's events are re-encoded from their decoded form (the first
// event carrying the part gets the replacement, later deltas "", snapshots
// the replacement). Redaction is allowed only in part_complete and
// buffer_all; elsewhere a redact decision aborts.
//
// A checker error, a missed per-check deadline included, follows the
// factory's fail mode (contract C5): closed aborts and returns the error,
// open passes and flags the verdict (criterion guard_error). A content type
// the guard does not decode, or an encoded body, in any mode but pass is
// held and aborted at Close (criterion undecoded_content_type). A guard that
// would hold more than Config.MaxHeldBytes, or track more than that much
// decoded text, aborts; in pass mode (which holds nothing but tracks each
// part's text until it is checked) the text bound follows the fail mode:
// closed aborts, open stops checking, flags the verdict and passes the rest.
//
// In buffer_all a Checker that is also a WholeTextChecker is asked once more
// at Close with each choice's whole text (structured-output validation, gap
// row N4); see WholeTextChecker for what its answer does.
//
// # SGUARD-1: the guarantee, per mode
//
//	| Mode          | Guaranteed                                       | Part types                 | Limit                                        |
//	|---------------|--------------------------------------------------|----------------------------|----------------------------------------------|
//	| pass          | Nothing is withheld. Checks observe and may      | all                        | none; detection only                         |
//	|               | abort the rest of the stream.                    |                            |                                              |
//	| hold_chars:N  | No decoded text within N characters of unchecked | text, refusal, reasoning   | patterns <= N characters; checks that answer |
//	|               | text is released. A pattern longer than N, or a  | (tool calls held whole)    | within the hold                              |
//	|               | check slower than the hold, can leak its head;   |                            |                                              |
//	|               | one longer than N+257 can leak whole before the  |                            |                                              |
//	|               | part's whole check aborts the rest.              |                            |                                              |
//	| part_complete | No byte of a part is released before that part   | all decoded parts, tool    | none, beyond the checker's own accuracy      |
//	|               | is complete and checked. Undecoded events are    | calls included             |                                              |
//	|               | held or dropped.                                 |                            |                                              |
//	| buffer_all    | Nothing is released before every part is checked.| all                        | none, beyond the checker's own accuracy      |
//
// The hold_chars limit, exactly: when the delta that completes a pattern of L
// characters arrives, at most the pattern's first L-N-1 characters (none for
// L <= N+1) have been released; an event is released whole, so coarser
// deltas release less. This holds for L <= N+HoldCharsLookback plus the
// delta's own length, the window a check sees; a longer pattern is caught
// only by the whole-part check when the part completes, by which time all
// but the part's last N characters may be out. TestHoldCharsLeaksOnlyBeyondN
// and TestHoldCharsChecksOnlyNewText pin this.
//
// Residuals the table does not cover: a pattern split between a decoded part
// and an undecoded event (each is checked on its own); a pattern split across
// undecoded events at different JSON paths, or longer than the 4 KiB running
// window; metadata fields the decoder models as carrying no content (ids,
// model names, an echoed request's instructions and tools on the Responses
// wire) are released unchecked. The framer reads "\r\n", "\n" and lone "\r"
// line ends and drops a leading byte order mark (review W1R-32).
//
// # Events per wire (internal/streamguard/wire)
//
// The wire is recognized from the shape of the first event or body, not
// from the provider. A text-bearing field the decoder does not model makes
// the event undecoded; a field holding only numbers, booleans or null is
// ignored (it cannot carry content).
//
//	| Wire                    | Decoded content                                   | Framing                                  | Undecoded (examples)                         |
//	|-------------------------|---------------------------------------------------|------------------------------------------|----------------------------------------------|
//	| OpenAI chat completions | choices[].delta content / refusal /               | role-only and usage-only chunks,         | logprobs with tokens, annotations, audio,    |
//	| (SSE "data:" chunks;    | reasoning_content / reasoning; tool_calls[]       | data: [DONE], comments                   | function_call, any other text field;         |
//	| JSON chat.completion)   | name + arguments; finish_reason ends the choice's |                                          | non-JSON data                                |
//	|                         | parts. Body: choices[].message, snapshots         |                                          |                                              |
//	| OpenAI Responses        | output_text / refusal / function_call_arguments / | response.created, .in_progress, .queued  | output_text.annotation.added, reasoning_text,|
//	| (SSE typed events;      | reasoning_summary_text .delta and .done;          | (an empty output); output_item.added of  | web/file search, image, computer and MCP     |
//	| JSON response)          | content_part / reasoning_summary_part .added and  | an empty message or reasoning item       | items, error, response.failed with an error  |
//	|                         | .done; output_item .added/.done; completed /      |                                          | message, any other text field                |
//	|                         | incomplete restate every part (snapshots)         |                                          |                                              |
//	| Anthropic messages      | content_block_start (text, thinking, tool_use     | message_start (empty content),           | citations, citations_delta, redacted_thinking|
//	| (SSE typed events;      | name); content_block_delta text_delta /           | message_delta, message_stop, ping,       | and server-tool blocks, error, any other     |
//	| JSON message)           | thinking_delta / input_json_delta;                | signature_delta, the stop of a block it  | text field                                   |
//	|                         | content_block_stop ends the block. Body: content[]| did not decode                           |                                              |
//	|                         | text / thinking / tool_use input (snapshots)      |                                          |                                              |
//	| OpenAI Realtime         | text and audio transcript .delta and .done;       | session.created / .updated, rate limits, | error and transcription.failed (its message  |
//	| (one compacted JSON     | function_call_arguments .delta / .done; audio     | input buffer events, a blank line        | checked), a differing restatement, another   |
//	| event per line,         | deltas on their transcript part (released under   |                                          | response's event, any other event type       |
//	| realtime.go)            | its verdict); output_item / response.done         |                                          |                                              |
//	|                         | restate parts (snapshots only when equal)         |                                          |                                              |
//
// On every SSE wire a snapshot that differs from the text its part's events
// carried is undecoded, never a replacement (W3 merge, MP-RT-3); the realtime
// wire applies the same rule.
package engine
