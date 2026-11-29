package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/applane"
	"github.com/marmutapp/superbased-observer/internal/models"
)

// The local app lane (hosted AI gateway plan L7, ruling L-172): the
// `/up/<id>` lanes an app built on this machine points its model client at.
// On such a lane the proxy already runs AI Apps admission, prices the call
// into api_turns and synthesizes an obs trace; this file adds what makes the
// lane an ENFORCING call path:
//
//   - the app identity the SDK sends: X-Superbased-Service reaches admission
//     and the synthesized span, and X-SBO-Request-Id is honoured (the call is
//     recorded under it) and echoed (gap 1 and 4 of the plan's section 1.11);
//   - the hard model allow-list of [proxy.app_lanes] models (gap 6);
//   - stream_options.include_usage on a chat-completions stream to a host
//     known to accept it (gap 5, APPLANE-2);
//   - the budget reservation through the AppLaneGate seam (gap 2): a hold at
//     the call's worst case before it is forwarded, closed at its actual
//     (or kept at the worst case when the usage never arrives).
//
// Every piece is inert on the default provider lanes (Plane B coding agents)
// and on a node with no app lane: the lane exists only once the user adds
// one (decision 8 of L-174). Enforcement is cooperative: the app holds the
// real provider key and could call the provider directly (APPLANE-1).

// AppLaneOptions configures the app-lane hardening. The zero value turns
// every piece off except the request-id and service headers, which are
// plain reads.
type AppLaneOptions struct {
	// Models is the hard model allow-list per lane id ([proxy.app_lanes]
	// models; applane.LanePatterns). nil ⇒ every model is allowed.
	Models map[string][]string
	// IncludeUsage injects stream_options.include_usage on a lane whose
	// upstream host takes it (applane.IncludeUsageHost).
	IncludeUsage bool
	// WorstCaseOutputTokens is the output ceiling a call is reserved at when
	// its body names none (0 ⇒ the config default).
	WorstCaseOutputTokens int
	// Gate is the optional budget reservation. nil ⇒ no reservation.
	Gate AppLaneGate
	// Refusals is the optional refusal record (W1-UPKEEP, the L7 residual
	// "a lane refusal writes no audit row"): every lane refusal (exposed
	// listener, model allow-list, budget) is handed to it after the refusal
	// is written. Bound at the obs wiring point, which writes the
	// metadata-only audit row; nil ⇒ refusals are logged only. When it also
	// implements AppLaneOutputSink, each guarded response's output decisions
	// are recorded there too (tracker W2M-65 F3).
	Refusals AppLaneRefusalSink
	// OutputGuards opens the output guard of a lane response (lane
	// W2-GUARD-WIRE, outputguard.go): the node's admission.output policy,
	// bound at the obs wiring point over internal/streamguard. nil ⇒ no
	// output guard, every lane response relays as before.
	OutputGuards OutputGuardFactory
}

// AppLaneRefusal is one refused lane call, metadata only: no request body,
// prompt or provider key crosses the seam.
type AppLaneRefusal struct {
	// Lane is the /up/<id> lane id.
	Lane string
	// Provider is the client family the refusal was written for.
	Provider string
	// Model is the model the request named ("" when the refusal came before
	// the body was read).
	Model string
	// User and Service are the app's client-asserted end user and service
	// ("" when absent or refused before they were read).
	User    string
	Service string
	// RequestID is the call's request id (the SDK's X-SBO-Request-Id when
	// valid, else the proxy's own).
	RequestID string
	// Status and Code are the HTTP status and the refusal code written.
	Status int
	Code   string
}

// AppLaneRefusalSink records lane refusals. Implementations must be safe for
// concurrent use and must not block the request for long (the proxy calls it
// after the refusal is written, on the request goroutine).
type AppLaneRefusalSink interface {
	RecordAppLaneRefusal(ctx context.Context, r AppLaneRefusal)
}

// AppLaneOutputRecord is one guarded lane response's output decisions
// (tracker W2M-65 F3), metadata only: criterion ids and flags, never the
// response, a prompt or a key.
type AppLaneOutputRecord struct {
	// Lane, Provider, Model, User, Service and RequestID identify the call,
	// as on AppLaneRefusal.
	Lane, Provider, Model, User, Service, RequestID string
	// Mode is the guard's hold-back mode.
	Mode OutputGuardMode
	// Criterion is the criterion whose abort ended the response ("" when
	// none did; guard_error for a guard that failed closed without naming
	// one, guard_encoded_refused for an encoded body).
	Criterion string
	// Blocked is true when the abort became a refusal before any byte (the
	// refusal itself is also handed to RecordAppLaneRefusal).
	Blocked bool
	// Flags are the criteria that fired without ending the response (flag
	// decisions, observe-mode findings, applied redactions).
	Flags []string
	// NotEnforced reports a check that did not run under an open fail mode.
	NotEnforced bool
}

// AppLaneOutputSink is the optional capability of an AppLaneRefusalSink that
// also records lane output decisions (AppLaneOutputRecord). Implementations
// follow RecordAppLaneRefusal's rules: safe for concurrent use, quick, a
// failure never changes the response.
type AppLaneOutputSink interface {
	RecordAppLaneOutput(ctx context.Context, r AppLaneOutputRecord)
}

// recordAppLaneOutput hands one output record to the refusal sink when it
// can record it (AppLaneOutputSink); otherwise the record is dropped (the
// abort is in the log). The response is already written.
func (p *Proxy) recordAppLaneOutput(r *http.Request, rec AppLaneOutputRecord) {
	sink, ok := p.appLanes.Refusals.(AppLaneOutputSink)
	if !ok {
		return
	}
	ctx := context.Background()
	if r != nil {
		ctx = context.WithoutCancel(r.Context())
	}
	sink.RecordAppLaneOutput(ctx, rec)
}

// refuseAppLane writes a lane refusal and hands it to the refusal sink. The
// response is written first, so a slow or failing sink never changes what
// the app sees.
func (p *Proxy) refuseAppLane(w http.ResponseWriter, r *http.Request, rf AppLaneRefusal, msg string) {
	writeAppLaneRefusal(w, rf.Provider, rf.Status, rf.Code, msg)
	if p.appLanes.Refusals == nil {
		return
	}
	ctx := context.Background()
	if r != nil {
		ctx = context.WithoutCancel(r.Context())
	}
	p.appLanes.Refusals.RecordAppLaneRefusal(ctx, rf)
}

// SetAppLaneModels swaps the live app-lane model allow-list
// ([proxy.app_lanes] models) whole, so a lane added or edited while the
// daemon runs is served under its list from its first call (the lane hot add
// sets the list before it installs a new lane). The map is copied; nil means
// no list applies to any lane. Safe for concurrent use.
func (p *Proxy) SetAppLaneModels(models map[string][]string) {
	next := cloneAppLaneModels(models)
	p.appLaneModels.Store(&next)
}

// AppLaneModels returns a copy of the live app-lane model allow-list.
func (p *Proxy) AppLaneModels() map[string][]string {
	if m := p.appLaneModels.Load(); m != nil {
		return cloneAppLaneModels(*m)
	}
	return nil
}

// cloneAppLaneModels deep-copies a model allow-list (nil stays nil).
func cloneAppLaneModels(models map[string][]string) map[string][]string {
	if models == nil {
		return nil
	}
	out := make(map[string][]string, len(models))
	for k, v := range models {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// AppLaneGate is the optional budget reservation of the local app lane.
// Bound at the obs wiring point (cmd/observer/obs_wire_proxy.go), which knows
// the machine's and the org's app caps and reads the recorded app spend, so
// internal/proxy never imports internal/obs (the reverse-import boundary).
// The seam is value-in/value-out; no obs type crosses it.
type AppLaneGate interface {
	// ReserveAppLane decides a lane call before it is forwarded. A refused
	// decision is answered 402 and never forwarded; an admitted one may
	// carry a hold the proxy closes exactly once on every exit path.
	ReserveAppLane(ctx context.Context, in AppLaneReserve) AppLaneDecision
}

// AppLaneReserve is the plain lane call the gate decides.
type AppLaneReserve struct {
	Lane      string
	Provider  string
	Model     string
	User      string
	Service   string
	RequestID string
	// WorstCaseUSD and WorstCaseTokens are the call's worst case: the
	// estimated prompt plus the full output ceiling.
	WorstCaseUSD    float64
	WorstCaseTokens int64
	// Priced is false when the cost engine has no price for Model.
	Priced bool
}

// AppLaneDecision is the gate's answer.
type AppLaneDecision struct {
	// Refused is true when a hard cap refuses the call (enforce mode only).
	Refused bool
	// Reason is the refusal's generic message (it may reach the app's end
	// user; the amounts stay on the operator surfaces).
	Reason string
	// Code is the refusal code ("budget_exceeded", "model_unpriced").
	Code string
	// Hold is the call's reservation; nil ⇒ nothing to close.
	Hold AppLaneHold
}

// AppLaneHold is one reserved lane call. CloseAppLane is called exactly once.
type AppLaneHold interface {
	CloseAppLane(c AppLaneClose)
}

// AppLaneOutcome is how a lane call's hold closes.
type AppLaneOutcome string

// The outcomes.
const (
	// AppLaneSettle books the call's actual cost.
	AppLaneSettle AppLaneOutcome = "settle"
	// AppLaneRelease refunds the hold: the call was never forwarded, or the
	// upstream refused it (a non-2xx answer bills nothing).
	AppLaneRelease AppLaneOutcome = "release"
	// AppLaneUnknown keeps the hold at its worst case: the call ran but its
	// usage never arrived (a cut stream, a provider that omitted it). Never
	// booked at $0 (plan section 3.6, item 8a).
	AppLaneUnknown AppLaneOutcome = "unknown"
)

// AppLaneClose is what the proxy learned about the call.
type AppLaneClose struct {
	Outcome AppLaneOutcome
	USD     float64
	Tokens  int64
	// Recorded is true when the gateway rail will also record the call's
	// spend (an obs sink is wired), so the gate's in-memory book can stop
	// counting it once the store's read catches up.
	Recorded bool
}

// appLaneCodeBudget and appLaneCodeModel are the lane's refusal codes, the
// org AI gateway's spelling (internal/aigateway/gwhttp).
const (
	appLaneCodeBudget = "budget_exceeded"
	appLaneCodeModel  = "model_not_allowed"
	// appLaneCodeExposed refuses an app lane on a listener bound beyond
	// loopback with no client authentication (decision 8: loopback only).
	appLaneCodeExposed = "app_lane_not_loopback"
)

// appLaneExposedMessage is the refusal of an app lane on an exposed
// listener.
const appLaneExposedMessage = "App lanes are served only by a proxy bound to loopback, or with client authentication enforced ([proxy].require_client_auth)."

// appLanesRefusedHere reports whether this listener refuses the /up/<id>
// app lanes: it is bound beyond loopback (Serve) and does not enforce client
// authentication, so anything that can reach it could use every lane, and a
// lane with a loopback upstream would relay the network to that loopback
// service (hosted AI gateway review L6; plan decision 8, loopback only). A
// bare Handler() (in-process, tests) is never exposed.
func (p *Proxy) appLanesRefusedHere() bool {
	return p.listenExposed.Load() && !p.ClientAuthEnforced()
}

// appLaneService reads the app's service name on a lane request ("" off a
// lane, or for an absent or malformed value).
func appLaneService(r *http.Request) string {
	if r == nil || obsUpstreamLane(r) == "" {
		return ""
	}
	return applane.NormalizeService(r.Header.Get(applane.HeaderService))
}

// appLaneRequestID returns the SDK's X-SBO-Request-Id when the request is on
// an app lane (lane != "") and the value is a valid id, else "".
func appLaneRequestID(r *http.Request, lane string) string {
	if lane == "" {
		return ""
	}
	id := strings.TrimSpace(r.Header.Get(applane.HeaderRequestID))
	if !applane.ValidRequestID(id) {
		return ""
	}
	return id
}

// appLaneModelAllowed applies the lane's model allow-list. ok=true when no
// list applies or the model matches.
func (p *Proxy) appLaneModelAllowed(lane, model string) bool {
	var models map[string][]string
	if m := p.appLaneModels.Load(); m != nil {
		models = *m
	}
	pats, has := applane.LanePatterns(models, lane)
	if !has {
		return true
	}
	return applane.ModelAllowed(pats, model)
}

// appLaneIncludeUsage reports whether a lane call takes the include_usage
// injection: a chat-completions request (never the Responses API; the
// caller classifies the path) to a host known to accept the field.
func (p *Proxy) appLaneIncludeUsage(upstream *url.URL, chatCompletions bool) bool {
	return p.appLanes.IncludeUsage && upstream != nil && chatCompletions &&
		applane.IncludeUsageHost(upstream.Hostname())
}

// appLaneWorstCase prices a lane call's worst case: the estimated prompt
// (body bytes / 4, the gateway's estimate) plus the full output ceiling (the
// body's max tokens, else the configured default). priced=false when the
// cost engine cannot price the model.
func (p *Proxy) appLaneWorstCase(model string, body []byte) (usd float64, tokens int64, priced bool) {
	in := int64(len(body) / 4)
	if in < 1 {
		in = 1
	}
	out := int64(requestMaxOutputTokens(body))
	if out <= 0 {
		out = int64(p.appLanes.WorstCaseOutputTokens)
		if out <= 0 {
			out = 4096
		}
	}
	tokens = in + out
	if p.cost == nil || model == "" {
		return 0, tokens, false
	}
	usd, priced = p.cost.Compute(model, CostTokens{Input: in, Output: out, At: p.now()})
	return usd, tokens, priced
}

// requestMaxOutputTokens reads the output ceiling a request body names: the
// largest of max_tokens (Anthropic, OpenAI chat), max_completion_tokens
// (OpenAI chat) and max_output_tokens (OpenAI Responses). 0 when none.
func requestMaxOutputTokens(body []byte) int {
	var raw struct {
		MaxTokens           int `json:"max_tokens"`
		MaxCompletionTokens int `json:"max_completion_tokens"`
		MaxOutputTokens     int `json:"max_output_tokens"`
	}
	if len(bytes.TrimSpace(body)) == 0 || json.Unmarshal(body, &raw) != nil {
		return 0
	}
	return max(raw.MaxTokens, raw.MaxCompletionTokens, raw.MaxOutputTokens)
}

// appLaneCloseFor maps a recorded turn to how its hold closes: a non-2xx
// answer releases (nothing billed), a turn with usage settles at its priced
// cost, and a 2xx turn with no usage keeps the worst case.
func appLaneCloseFor(t models.APITurn, status int, recorded bool) AppLaneClose {
	if status < 200 || status >= 300 || (t.HTTPStatus != 0 && (t.HTTPStatus < 200 || t.HTTPStatus >= 300)) {
		return AppLaneClose{Outcome: AppLaneRelease}
	}
	if t.Model == "" || isEmptyUsage(t) {
		return AppLaneClose{Outcome: AppLaneUnknown}
	}
	return AppLaneClose{
		Outcome:  AppLaneSettle,
		USD:      t.CostUSD,
		Tokens:   t.InputTokens + t.OutputTokens + t.CacheReadTokens + t.CacheCreationTokens,
		Recorded: recorded,
	}
}

// writeAppLaneRefusal writes a lane refusal in the provider's error shape,
// with the org AI gateway's code, so a model SDK raises it as an ordinary
// API error and the superbased SDK helpers parse it like a gateway refusal.
func writeAppLaneRefusal(w http.ResponseWriter, provider string, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(appLaneRefusalBody(provider, status, code, msg))
}

// appLaneRefusalBody builds the provider-shaped refusal body.
func appLaneRefusalBody(provider string, status int, code, msg string) []byte {
	var body []byte
	if provider == models.ProviderOpenAI {
		typ := "permission_error"
		if status == http.StatusPaymentRequired {
			typ = "insufficient_quota"
		}
		body, _ = json.Marshal(map[string]any{
			"error": map[string]any{"message": msg, "type": typ, "code": code},
		})
		return body
	}
	typ := "permission_error"
	if status == http.StatusPaymentRequired {
		typ = "billing_error"
	}
	body, _ = json.Marshal(map[string]any{
		"type":  "error",
		"error": map[string]any{"type": typ, "message": msg, "code": code},
	})
	return body
}
