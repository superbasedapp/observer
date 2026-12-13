package proxy

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/applane"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/streamend"
)

// outputguard.go is the node's output guard on the local app lane (AI
// gateway wave 2, lane W2-GUARD-WIRE, scope 11): the same S-2 response guard
// the org AI gateway runs (internal/aigateway seams.go, C1-C8), on the
// /up/<id> lanes an app built on this machine points its model client at.
//
// internal/proxy imports neither internal/obs nor internal/aigateway nor
// internal/streamguard (tests/invariant/obs_boundary_test.go,
// aigateway_boundary_test.go): the guard reaches the proxy through
// AppLaneOptions.OutputGuards, a factory func with plain proxy-local types
// that the obs wiring point (cmd/observer/obs_wire_proxy.go) builds over
// internal/streamguard, the one guard core. A nil factory, a lane request the
// factory answers with no guard, a default provider lane (Plane B) and a
// non-2xx answer all relay exactly as before this file existed.
//
// The rules, mirroring internal/aigateway/gwhttp/guardrelay.go:
//
//   - C1: in pass mode the status and headers go out at once; in any other
//     mode they are withheld until the first non-empty release or Close.
//   - C2: an abort before anything was released is a 403 output_blocked in
//     the client's error dialect (appLaneRefusalBody); after a release an
//     event stream ends with its wire's own error event carrying the code
//     (internal/streamend, the table the org gateway uses, E2E-14), which the
//     provider SDKs raise, never the blocked text. A guarded event stream
//     releases whole events only, so the error event never follows half an
//     event. A holding guard sends no status until the first content passed
//     it, so an upstream that thinks for long before its first content
//     reaches the app as no first byte until then (the gateway's C1 note).
//   - C3: in any mode but pass the upstream Content-Length is dropped; a
//     non-streamed body in part_complete or buffer_all released whole at
//     Close gets the length of the released body.
//   - C4 (tracker W2M-65 F5, one rule with the org gateway): the proxy asks
//     the upstream for Accept-Encoding: identity (its transport disables
//     compression so SSE flushes at once, so it never decodes gzip itself);
//     an answer that still carries a Content-Encoding is refused before any
//     byte whenever a guard applies, in every mode, pass included (403
//     guard_encoded_refused): no encoded body reaches a guard. An unguarded
//     answer keeps its Content-Encoding header on the way to the app.
//   - C5/C6: a factory or guard error fails closed. The factory carries the
//     policy's fail mode and per-check deadline, so an observe-mode guard
//     does not return the error.
//   - C8, the ledger rule: usage is read from the UPSTREAM bytes, never the
//     released ones. Holding, redacting or dropping never changes what is
//     recorded in api_turns or how the lane's budget hold closes.
//   - The record (tracker W2M-65 F3): once the response ends, its output
//     decisions (the abort's criterion, the guard's flags and observe-mode
//     findings, an unenforced check) go to the lane's refusal sink when it
//     can record them (AppLaneOutputSink), the same metadata-only admission
//     event log lane refusals land in.

// OutputGuardMode is a node output guard's hold-back mode: the org AI
// gateway's S-2 vocabulary (aigateway.GuardMode), as plain strings.
type OutputGuardMode string

// The four hold-back modes.
const (
	// OutputGuardPass releases every chunk as it arrives; checks only
	// observe and may end the rest. It guarantees nothing.
	OutputGuardPass OutputGuardMode = "pass"
	// OutputGuardHoldChars releases text N characters behind the newest
	// checked text.
	OutputGuardHoldChars OutputGuardMode = "hold_chars"
	// OutputGuardPartComplete releases a part only once it is complete and
	// checked.
	OutputGuardPartComplete OutputGuardMode = "part_complete"
	// OutputGuardBufferAll releases nothing before the response ends.
	OutputGuardBufferAll OutputGuardMode = "buffer_all"
)

// OutputGuardAction is a guard verdict's action (aigateway.GuardAction).
type OutputGuardAction string

// The four verdict actions.
const (
	OutputGuardActionPass   OutputGuardAction = "pass"
	OutputGuardActionHold   OutputGuardAction = "hold"
	OutputGuardActionAbort  OutputGuardAction = "abort"
	OutputGuardActionRedact OutputGuardAction = "redact"
)

// OutputGuardVerdict is a guard's decision on what it has seen so far.
// Undecoded counts the events it held or dropped undecoded (C7).
type OutputGuardVerdict struct {
	Action            OutputGuardAction
	Criterion, Reason string
	Undecoded         int
}

// OutputGuard inspects one lane response and decides what is released to
// the app. Write and Close are called from the one goroutine relaying the
// response; the context carries the request's cancellation.
type OutputGuard interface {
	// Mode is the guard's hold-back mode for this response.
	Mode() OutputGuardMode
	// Write takes the next upstream chunk and returns what may be released.
	Write(ctx context.Context, chunk []byte) (release []byte, v OutputGuardVerdict, err error)
	// Close ends the response and returns what remains to release. A Close
	// whose context is already done ends an aborted response: the guard
	// drops what it holds and releases nothing.
	Close(ctx context.Context) (release []byte, v OutputGuardVerdict, err error)
}

// OutputGuardFindings is what a guard recorded about a response without
// acting on it (the guard core's Findings in plain types): criterion ids
// that fired without ending the response (flag decisions, observe-mode
// findings, applied redactions) and whether a check went unenforced.
type OutputGuardFindings struct {
	Flags       []string
	NotEnforced bool
}

// OutputGuardFindingsReporter is the optional capability of an OutputGuard
// that reports its findings; the relay asks once the response ends.
type OutputGuardFindingsReporter interface {
	Findings() OutputGuardFindings
}

// OutputGuardMeta is what the factory knows about a lane response before its
// first byte. It carries no content.
type OutputGuardMeta struct {
	// Lane is the /up/<id> lane id.
	Lane string
	// Provider is the client family (models.Provider*).
	Provider string
	// Model is the model the request named; Service, User and RequestID are
	// the app's identity headers as the lane read them.
	Model, Service, User, RequestID string
	// Endpoint is the request path.
	Endpoint string
	// ContentType and ContentEncoding are the upstream response's.
	ContentType, ContentEncoding string
	// Streaming is true for an event-stream response.
	Streaming bool
	// StatusCode is the upstream status (always 2xx: other answers are
	// never guarded).
	StatusCode int
}

// OutputGuardFactory opens the output guard for one lane response. A nil
// guard and nil error means no guard: the response relays as it would
// without a factory. An error fails the response closed (C5): 403
// output_blocked, nothing released.
type OutputGuardFactory func(ctx context.Context, meta OutputGuardMeta) (OutputGuard, error)

// appLaneCodeOutputBlocked is the lane's output refusal code, the org AI
// gateway's spelling.
const appLaneCodeOutputBlocked = "output_blocked"

// appLaneCodeEncoded is the lane's C4 refusal code (an encoded answer a
// guard cannot read), the org AI gateway's spelling.
const appLaneCodeEncoded = "guard_encoded_refused"

// outputGuardCriterionError is the criterion recorded for a guard that
// failed closed without naming one (a factory or guard error), the guard
// core's spelling.
const outputGuardCriterionError = "guard_error"

// encodedMessage is the client message of a guard_encoded_refused refusal.
const encodedMessage = "The upstream sent an encoded response this machine's output policy cannot check, so none of it was released."

// appLaneCodeUpstreamUnavailable answers a held response whose upstream read
// failed before anything was released.
const appLaneCodeUpstreamUnavailable = "upstream_unavailable"

// outputBlockedMessage is the client message of an output_blocked refusal.
const outputBlockedMessage = "The response was blocked by this machine's output policy before any of it was released."

// outputRelay releases one guarded lane response to the client.
type outputRelay struct {
	p       *Proxy
	ctx     context.Context
	w       http.ResponseWriter
	r       *http.Request
	flusher http.Flusher
	status  int
	stream  bool
	refusal AppLaneRefusal

	guard OutputGuard
	mode  OutputGuardMode

	headersOut bool
	released   int64
	// wire is the event stream's wire (by the request path, else the lane's
	// provider; "" for a response that is not an event stream or a wire with
	// no error event). For such a stream only whole events are written: the
	// bytes of an unfinished one wait in pending; torn is set once an event
	// longer than maxPendingEvent had to go out unfinished.
	wire    streamend.Wire
	pending []byte
	torn    bool
	// aborted is set once the guard aborted (or a write failed): nothing
	// more is released.
	aborted bool
	// blocked is set when the abort became a 403 before any release.
	blocked bool
	// writeFailed is set once a write to the client failed.
	writeFailed bool
	// criterion is the criterion of the guard's abort ("" none), and
	// recorded is set once the response's output record went to the sink
	// (tracker W2M-65 F3).
	criterion string
	recorded  bool
}

// openOutputGuard opens the output guard of a lane response, or returns nil
// when no guard applies (no factory, not a lane, a non-2xx answer, or the
// factory answered no guard). refused is true when the response was
// refused before any byte (a factory error, C5; an encoded body, which no
// guard reads in any mode, C4): the refusal is already written, the output
// record handed to the sink, and the caller must release nothing, only read
// the upstream for its usage.
func (p *Proxy) openOutputGuard(w http.ResponseWriter, r *http.Request, meta OutputGuardMeta, refusal AppLaneRefusal) (rl *outputRelay, refused bool) {
	if p.appLanes.OutputGuards == nil || meta.Lane == "" || meta.StatusCode < 200 || meta.StatusCode >= 300 {
		return nil, false
	}
	ctx := r.Context()
	g, err := p.appLanes.OutputGuards(ctx, meta)
	rl = &outputRelay{p: p, ctx: ctx, w: w, r: r, status: meta.StatusCode, stream: meta.Streaming, refusal: refusal}
	rl.flusher, _ = w.(http.Flusher)
	if err != nil {
		p.logger.Warn("proxy: app lane output guard could not open; failing closed", "lane", meta.Lane, "err", err)
		rl.abortWith(outputGuardCriterionError, appLaneCodeOutputBlocked, outputBlockedMessage)
		rl.record()
		return nil, true
	}
	if g == nil {
		return nil, false
	}
	rl.guard, rl.mode = g, g.Mode()
	if meta.Streaming {
		rl.wire = laneStreamWire(meta)
	}
	if encodedBody(meta.ContentEncoding) {
		// C4 (W2M-65 F5): no guard reads an encoded body, in any mode. Close
		// sees an aborted context, so the guard drops what it holds.
		_, _, _ = g.Close(abortedContext(ctx))
		rl.abortWith(appLaneCodeEncoded, appLaneCodeEncoded, encodedMessage)
		rl.record()
		return nil, true
	}
	if rl.mode == OutputGuardPass {
		return rl, false
	}
	// C3: a holding guard changes the body, so the upstream length is void.
	w.Header().Del("Content-Length")
	return rl, false
}

// holding reports whether the relay withholds the status and headers until
// the first release (C1): a guard in any mode but pass.
func (rl *outputRelay) holding() bool {
	return rl != nil && rl.guard != nil && rl.mode != OutputGuardPass
}

// encodedBody reports whether a Content-Encoding leaves the bytes encoded.
func encodedBody(encoding string) bool {
	e := strings.ToLower(strings.TrimSpace(encoding))
	return e != "" && e != "identity"
}

// abortedContext returns a context derived from ctx that is already done:
// by the S-2 convention a done context at Close means the response aborted.
func abortedContext(ctx context.Context) context.Context {
	c, cancel := context.WithCancel(ctx)
	cancel()
	return c
}

// writeLaneStatus writes a lane response's status at once unless its guard
// withholds it (C1). Unguarded and pass-mode responses keep today's order:
// status and headers before the first byte.
func writeLaneStatus(w http.ResponseWriter, status int, rl *outputRelay) {
	if rl.holding() {
		return
	}
	w.WriteHeader(status)
	if rl != nil {
		rl.headersOut = true
	}
}

// writeHeaders writes the status once (the headers were copied earlier).
func (rl *outputRelay) writeHeaders() {
	if rl.headersOut {
		return
	}
	rl.w.WriteHeader(rl.status)
	rl.headersOut = true
}

// chunk takes the next upstream chunk. stop is true once nothing more may be
// released (an abort or a client write failure).
func (rl *outputRelay) chunk(b []byte) (stop bool) {
	if rl.aborted {
		return true
	}
	release, v, err := rl.guard.Write(rl.ctx, b)
	return rl.apply(release, v, err)
}

// finish ends a response whose upstream body was read to its end: the
// guard's Close and its last release (C1, C3).
func (rl *outputRelay) finish() {
	if rl.aborted {
		return
	}
	release, v, err := rl.guard.Close(rl.ctx)
	if err != nil || v.Action == OutputGuardActionAbort {
		rl.logAbort(v, err)
		rl.abortWith(abortCriterion(v, err), appLaneCodeOutputBlocked, outputBlockedMessage)
		rl.record()
		return
	}
	if !rl.headersOut && !rl.stream && (rl.mode == OutputGuardPartComplete || rl.mode == OutputGuardBufferAll) {
		rl.w.Header().Set("Content-Length", strconv.Itoa(len(release)))
	}
	if len(release) > 0 || len(rl.pending) > 0 {
		_ = rl.release(release, true)
	} else {
		rl.writeHeaders()
	}
	rl.record()
}

// cut ends a response whose upstream read stopped early (a read error or a
// cancelled request): what the guard holds is never released. A holding
// guard that released nothing leaves the app without a status, so it gets a
// 502 instead of an empty 200.
func (rl *outputRelay) cut() {
	if rl.aborted {
		return
	}
	_, _, _ = rl.guard.Close(abortedContext(rl.ctx))
	rl.aborted = true
	rl.record()
	if rl.ctx.Err() != nil || rl.headersOut || rl.released > 0 {
		return
	}
	rl.headersOut = true
	clearUpstreamHeaders(rl.w.Header())
	writeAppLaneRefusal(rl.w, rl.refusal.Provider, http.StatusBadGateway, appLaneCodeUpstreamUnavailable,
		"The upstream response failed before any of it was released.")
}

// apply acts on one guard verdict.
func (rl *outputRelay) apply(release []byte, v OutputGuardVerdict, err error) bool {
	if err != nil || v.Action == OutputGuardActionAbort {
		rl.logAbort(v, err)
		rl.abortWith(abortCriterion(v, err), appLaneCodeOutputBlocked, outputBlockedMessage)
		rl.record()
		return true
	}
	if len(release) == 0 {
		return false
	}
	return rl.write(release)
}

// logAbort records why the guard aborted (no content: the criterion and
// reason only).
func (rl *outputRelay) logAbort(v OutputGuardVerdict, err error) {
	if err != nil {
		rl.p.logger.Info("proxy: app lane output guard failed closed", "lane", rl.refusal.Lane, "err", err)
		return
	}
	rl.p.logger.Info("proxy: app lane output guard aborted", "lane", rl.refusal.Lane, "criterion", v.Criterion)
}

// abortCriterion is the criterion an abort is recorded under: the verdict's,
// else the guard core's error criterion (a call that failed closed).
func abortCriterion(v OutputGuardVerdict, err error) string {
	if v.Criterion != "" {
		return v.Criterion
	}
	if err != nil || v.Action == OutputGuardActionAbort {
		return outputGuardCriterionError
	}
	return ""
}

// abortWith applies C2: a 403 refusal with code when nothing went out, else
// an event stream ends with its wire's error event (endStreamWithError).
// criterion is the abort's, kept for the output record (the first abort's
// wins).
func (rl *outputRelay) abortWith(criterion, code, msg string) {
	rl.aborted = true
	if rl.criterion == "" {
		rl.criterion = criterion
	}
	if rl.headersOut || rl.released > 0 {
		rl.endStreamWithError(code)
		return
	}
	rl.headersOut = true
	rl.blocked = true
	clearUpstreamHeaders(rl.w.Header())
	rf := rl.refusal
	rf.Status, rf.Code = http.StatusForbidden, code
	rl.p.refuseAppLane(rl.w, rl.r, rf, msg)
}

// record hands the response's output decisions to the lane's sink once
// (tracker W2M-65 F3): the abort's criterion, the guard's findings (flag
// and observe-mode criteria, an unenforced check) and whether the response
// was refused before any byte. Nothing to record (a clean pass) records
// nothing; a sink without the capability (AppLaneOutputSink) records
// nothing either, and the abort stays in the log (logAbort).
func (rl *outputRelay) record() {
	if rl.recorded {
		return
	}
	rl.recorded = true
	rec := AppLaneOutputRecord{
		Lane: rl.refusal.Lane, Provider: rl.refusal.Provider, Model: rl.refusal.Model,
		User: rl.refusal.User, Service: rl.refusal.Service, RequestID: rl.refusal.RequestID,
		Mode: rl.mode, Criterion: rl.criterion, Blocked: rl.blocked,
	}
	if fr, ok := rl.guard.(OutputGuardFindingsReporter); ok {
		f := fr.Findings()
		rec.Flags, rec.NotEnforced = append([]string(nil), f.Flags...), f.NotEnforced
	}
	if rec.Criterion == "" && len(rec.Flags) == 0 && !rec.NotEnforced {
		return
	}
	rl.p.recordAppLaneOutput(rl.r, rec)
}

// streamCutMessage is the message of the error event that ends a stream
// whose rest was blocked after part of it was released.
const streamCutMessage = "The rest of the response was blocked by this machine's output policy."

// maxPendingEvent bounds the bytes of one unfinished event held back
// (pending); a longer event goes out as it is and the stream is torn: a
// later block ends it without an error event, which would not parse after
// half an event.
const maxPendingEvent = 1 << 20

// laneProviderWires is the wire of a lane's event stream whose path names no
// endpoint (streamend.WireForPath), by the lane's client family.
var laneProviderWires = map[string]streamend.Wire{
	models.ProviderOpenAI:    streamend.OpenAIChat,
	models.ProviderAnthropic: streamend.AnthropicMessages,
	models.ProviderGoogle:    streamend.GeminiGenerate,
}

// laneStreamWire is the wire of a lane's event stream: the lane does not
// translate, so the request path names it, else the lane's provider.
func laneStreamWire(meta OutputGuardMeta) streamend.Wire {
	if w := streamend.WireForPath(meta.Endpoint); w != "" {
		return w
	}
	return laneProviderWires[meta.Provider]
}

// endStreamWithError ends an event stream that already released part of
// the response with its wire's error event carrying code (E2E-14). It writes
// nothing for a response that is not an event stream, a wire with no error
// event, a torn stream, or a client that already went away.
func (rl *outputRelay) endStreamWithError(code string) {
	if rl.wire == "" || rl.torn || rl.writeFailed {
		return
	}
	ev, ok := streamend.Event(rl.wire, streamend.Error{
		Status: http.StatusForbidden, Type: "permission_error", Code: code, Message: streamCutMessage,
	})
	if !ok {
		return
	}
	rl.writeHeaders()
	if _, err := rl.w.Write(ev); err != nil {
		rl.writeFailed = true
		return
	}
	if rl.flusher != nil {
		rl.flusher.Flush()
	}
}

// write releases b to the client.
func (rl *outputRelay) write(b []byte) bool { return rl.release(b, false) }

// release writes b. An event stream (wire set) writes whole events only: the
// bytes after the last blank line wait in pending for the rest of their
// event, so a block later never follows half an event (an abort or a cut
// drops them). final, the upstream's end, writes what waits. An event longer
// than maxPendingEvent goes out as it is (torn).
func (rl *outputRelay) release(b []byte, final bool) bool {
	if rl.wire == "" || rl.torn {
		return rl.writeOut(b)
	}
	rl.pending = append(rl.pending, b...)
	n := len(rl.pending)
	if !final {
		n = streamend.CompleteEvents(rl.pending)
		if n == 0 && len(rl.pending) > maxPendingEvent {
			n, rl.torn = len(rl.pending), true
		}
	}
	if n == 0 {
		return false
	}
	stop := rl.writeOut(rl.pending[:n])
	rl.pending = append(rl.pending[:0], rl.pending[n:]...)
	return stop
}

// writeOut writes b to the client (headers first when withheld), flushed.
func (rl *outputRelay) writeOut(b []byte) bool {
	rl.writeHeaders()
	if _, err := rl.w.Write(b); err != nil { //nolint:gosec // G705: the upstream's response bytes relayed to the app under the upstream's own Content-Type, as the unguarded relay does
		rl.aborted, rl.writeFailed = true, true
		rl.record()
		return true
	}
	rl.released += int64(len(b))
	if rl.flusher != nil {
		rl.flusher.Flush()
	}
	return false
}

// clearUpstreamHeaders drops the upstream's headers copied onto a response
// that becomes a refusal, keeping the proxy's own (the request-id echo and
// the budget warning).
func clearUpstreamHeaders(h http.Header) {
	for k := range h {
		switch http.CanonicalHeaderKey(k) {
		case http.CanonicalHeaderKey(HeaderBudgetWarning), http.CanonicalHeaderKey(applane.HeaderRequestID):
		default:
			h.Del(k)
		}
	}
}

// teeStreamGuarded is teeStream for a guarded lane stream: every upstream
// chunk is kept for usage extraction (C8: the ledger reads the upstream
// bytes) and handed to the guard, which decides what is released. A nil
// relay is teeStream exactly. After an abort the upstream read stops, as
// the org gateway's does; upstreamDone reports whether the upstream body
// was read to its end (it is true for an unguarded stream that ended).
// firstChunkAt is teeStream's: the first upstream body bytes' arrival,
// whatever the guard then released.
func (p *Proxy) teeStreamGuarded(ctx context.Context, w http.ResponseWriter, body io.Reader, rl *outputRelay) (captured []byte, upstreamDone bool, firstChunkAt time.Time) {
	if rl == nil {
		captured, firstChunkAt = p.teeStream(ctx, w, body)
		return captured, true, firstChunkAt
	}
	const maxStreamBufferBytes = 4 * 1024 * 1024
	captured = make([]byte, 0, 4*1024)
	chunk := make([]byte, 4*1024)
	for {
		if ctx.Err() != nil {
			rl.cut()
			return captured, false, firstChunkAt
		}
		n, err := body.Read(chunk)
		if n > 0 {
			if firstChunkAt.IsZero() {
				firstChunkAt = p.now()
			}
			if len(captured) < maxStreamBufferBytes {
				captured = append(captured, chunk[:min(n, maxStreamBufferBytes-len(captured))]...)
			}
			if rl.chunk(chunk[:n]) {
				return captured, false, firstChunkAt
			}
		}
		if err == io.EOF {
			rl.finish()
			return captured, true, firstChunkAt
		}
		if err != nil {
			rl.cut()
			return captured, false, firstChunkAt
		}
	}
}

// releaseGuardedBody releases a whole non-streamed lane body through the
// relay: one Write and the Close. The caller has the upstream bytes for
// usage; this only decides what the app sees.
func (rl *outputRelay) releaseGuardedBody(body []byte) {
	if len(body) > 0 && rl.chunk(body) {
		return
	}
	rl.finish()
}

// readUpstreamForUsage reads a refused lane response's upstream body (capped
// like teeStream's copy) for its usage: what the provider sent is what it
// bills, released or not (C8).
func readUpstreamForUsage(body io.Reader) []byte {
	const maxStreamBufferBytes = 4 * 1024 * 1024
	b, _ := io.ReadAll(io.LimitReader(body, maxStreamBufferBytes))
	return b
}
