package judgeclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dataauthority"
	"github.com/marmutapp/superbased-observer/internal/llmwire"
)

// Client calls an OpenAI-compatible /chat/completions endpoint (OpenRouter by
// default) for a single LLM-as-judge turn and returns the reply text. It is the
// ONE judge implementation behind the obs eval and admission judges (wired in
// cmd/observer/obs_wire.go) and the Projects alignment judge tier (wired in
// cmd/observer/alignment_wire.go). It imports no internal/obs package, so the
// alignment tier needs no Plane A code. It makes an outbound call only when a
// configured judge is invoked.
//
// The request is tagged for downstream attribution: the X-SBO-Eval header and
// the OpenRouter X-Title carry "superbased-observer eval" so the judge spend
// can be told apart from app traffic (plan §15 Q4 — full proxy-routed cost
// capture + sbo.eval spend-exclusion is the documented follow-up).
//
// hv is the Authorization header value's credential portion, sourced from an
// env var by the caller (never written to config or disk).
type Client struct {
	baseURL string
	hv      string
	httpc   *http.Client
	// scrubPrompt, when set, redacts secrets from the prompt BEFORE it is
	// sent upstream so raw secrets never egress to a hosted judge (admission
	// spec §5). Set only for a REMOTE judge (hosting != local) at the wiring
	// point; nil for a loopback judge (no egress, no overhead). Injected as a
	// func so this generic client keeps no internal/scrub import.
	scrubPrompt func(string) string
	// maxPromptBytes caps the prompt sent upstream (0 = uncapped) — a payload
	// ceiling for a remote judge (admission spec §5). A prompt over it is
	// REFUSED with ErrJudgePromptTooLarge, never cut (ADM-JUDGE-1): the
	// caller windows its content to fit (PromptLimit).
	maxPromptBytes int
	// schemaOff, when set, records that this judge endpoint rejected a
	// json_schema response_format once: later structured turns skip the
	// schema instead of failing a first attempt every call. Shared by the
	// copies a builder returns (a pointer); nil disables the memory.
	schemaOff *atomic.Bool
	// maxTokens caps the judge REPLY length (0 = omit the field, provider
	// default). The reply is only a short JSON verdict, so a tight cap bounds
	// latency + cost. Defaulted by New; overridable from config via
	// WithTuning.
	maxTokens int
	// maxTokensSet is true when config set maxTokens (WithTuning); a
	// reasoning-profile request then keeps it instead of raising it to
	// llmwire.ReasoningMinReplyTokens.
	maxTokensSet bool
	// profile and effort are the [observability.judge] request_profile and
	// reasoning_effort keys (WithRequestProfile); resolved per call against
	// the model id by resolveShape (profile.go).
	profile string
	effort  string
	// numCtx, when >0 AND the judge is loopback-local, is passed through as an
	// Ollama-style context-window hint. It is NEVER sent to a remote judge (a
	// hosted OpenAI-compatible API rejects unknown fields). 0 = omit.
	numCtx int
	// retries is the number of ADDITIONAL attempts on a retryable failure
	// (transport error, request timeout, or 5xx) beyond the first. 0 = a
	// single attempt.
	retries int
	// local marks a loopback/no-egress judge (Ollama-style). When true the
	// credential may be empty (a local host needs no API key) and an
	// Ollama-style num_ctx hint may be passed through. Derived from the base
	// URL at construction — hosting is URL-derived throughout this codebase
	// (there is no hosting= config field; HostingLabel uses the same test).
	local bool
}

const (
	// defaultJudgeMaxTokens caps the judge reply by default — a {"score",
	// "rationale"} verdict fits comfortably; this stops a chatty model from
	// streaming an unbounded reply and bounds hosted-judge cost.
	defaultJudgeMaxTokens = 512
	// defaultJudgeRetries is the default number of ADDITIONAL attempts on a
	// retryable failure (so one automatic retry).
	defaultJudgeRetries = 1
	// judgeRetryBackoff is the pause between judge attempts (context-bounded).
	judgeRetryBackoff = 400 * time.Millisecond
	// judgeMaxResponseBytes caps the upstream body read.
	judgeMaxResponseBytes = 1 << 20
	// judgeSystemPrompt is the fixed judge instruction. It must not override
	// the reply shape a caller's prompt asks for: the admission rubric asks
	// for {"verdicts":[...]}, and a GPT-5 judge given a fixed {score,
	// rationale} shape here followed the system message about one call in
	// six, which admission could not read (live re-check of L-02). The
	// {score, rationale} shape stays the default for a prompt that names
	// none (an eval llm_judge prompt written by a user).
	judgeSystemPrompt = "You are a strict evaluation judge. Reply with JSON only, nothing else. When the user message specifies a JSON reply format, use exactly that format. Otherwise reply with a JSON object {\"score\": <0..1>, \"rationale\": <short>}."
)

// New returns a judge client for baseURL with credential hv (the
// Authorization header value's credential portion, read from an env var by the
// caller, never from disk).
func New(baseURL, hv string) Client {
	base := strings.TrimRight(baseURL, "/")
	return Client{
		baseURL:   base,
		hv:        hv,
		httpc:     &http.Client{Timeout: 60 * time.Second},
		maxTokens: defaultJudgeMaxTokens,
		retries:   defaultJudgeRetries,
		local:     IsLoopbackURL(base),
		schemaOff: new(atomic.Bool),
	}
}

// WithTuning overrides the reply cap and the (local-only) context-window hint
// from config; a zero/negative value leaves the constructor default untouched.
// It is the config seam for [observability.judge] max_tokens / num_ctx — the
// wiring point applies it after New. Returns
// a copy (value receiver), matching WithEgressScrub's builder style.
func (j Client) WithTuning(maxTokens, numCtx int) Client {
	if maxTokens > 0 {
		j.maxTokens = maxTokens
		j.maxTokensSet = true
	}
	if numCtx > 0 {
		j.numCtx = numCtx
	}
	return j
}

// WithRequestProfile sets the request profile (ProfileAuto, ProfileChat or
// ProfileReasoning; "" is auto) and an optional reasoning-effort override
// (sent only on the reasoning profile; "" takes the model family's default).
// It is the config seam for [observability.judge] request_profile /
// reasoning_effort. Returns a copy.
func (j Client) WithRequestProfile(profile, effort string) Client {
	j.profile = profile
	j.effort = effort
	return j
}

// IsLoopbackURL reports whether a base URL points at the loopback
// interface — the "local" hosting bucket this codebase derives from the URL
// (HostingLabel uses the same test; there is no hosting= config field). A
// loopback judge is treated as no-egress: its credential may be empty and an
// Ollama-style num_ctx hint may be passed through.
//
// The actual grammar (exact-host allow-list, not a substring test) lives in
// internal/dataauthority.IsLoopbackJudgeEndpoint — the JUDGE-1 egress gate's
// pure copy — so there is exactly one owner of "is this endpoint local"
// shared by the live client here and the egress-gate decision there. This
// wrapper keeps the client's callers on one short name.
func IsLoopbackURL(baseURL string) bool {
	return dataauthority.IsLoopbackJudgeEndpoint(baseURL)
}

// WithEgressScrub returns a copy of the judge that caps and secret-redacts the
// prompt before sending — applied for a REMOTE judge so raw secrets never
// leave to a hosted judge (admission spec §5). scrub may be nil (cap only).
func (j Client) WithEgressScrub(scrub func(string) string, maxBytes int) Client {
	j.scrubPrompt = scrub
	j.maxPromptBytes = maxBytes
	return j
}

// ErrJudgePromptTooLarge is returned (wrapped in a *PromptTooLargeError) when
// a prompt is over the judge's prompt cap. The client never cuts a prompt: a
// cut drops the tail of the judged content and the format instructions, which
// let padding hide a payload from the judge (ADM-JUDGE-1).
var ErrJudgePromptTooLarge = errors.New("judge: prompt is over the judge's size limit")

// PromptTooLargeError is the over-limit refusal. It matches
// ErrJudgePromptTooLarge with errors.Is and reports JudgePromptTooLarge, the
// capability the admission engine reads off the error (it never imports this
// package).
type PromptTooLargeError struct {
	Size  int
	Limit int
}

func (e *PromptTooLargeError) Error() string {
	return fmt.Sprintf("%s (%d bytes, limit %d)", ErrJudgePromptTooLarge.Error(), e.Size, e.Limit)
}

// Is matches ErrJudgePromptTooLarge.
func (e *PromptTooLargeError) Is(target error) bool { return target == ErrJudgePromptTooLarge }

// JudgePromptTooLarge reports true: the content, not the judge, caused it.
func (e *PromptTooLargeError) JudgePromptTooLarge() bool { return true }

// checkSize refuses a prompt of size bytes over the cap.
func (j Client) checkSize(size int) error {
	if j.maxPromptBytes > 0 && size > j.maxPromptBytes {
		return &PromptTooLargeError{Size: size, Limit: j.maxPromptBytes}
	}
	return nil
}

// precheck validates the credential and model before any call.
func (j Client) precheck(model string) error {
	// A loopback/local judge (Ollama-style) needs no API key — only a remote
	// judge requires a credential (admission spec §5 / gap-audit §5.3).
	if j.hv == "" && !j.local {
		return fmt.Errorf("judge credential is empty - set the env var named by [observability.eval] judge_api_key_env (default OPENROUTER_API_KEY), or point base_url at a loopback host for a local no-key judge")
	}
	if model == "" {
		return fmt.Errorf("judge model is empty - set [observability.eval] judge_model or the scorer's model= param")
	}
	return nil
}

// Complete sends one judge turn for model and returns the reply text.
//
// Egress guardrails for a REMOTE judge (admission spec §5): the prompt is
// secret-redacted before it leaves, and a prompt over the cap (checked before
// and after the scrub) is refused with ErrJudgePromptTooLarge, never cut. Both
// are no-ops for a loopback/local judge (fields unset at wiring).
func (j Client) Complete(ctx context.Context, model, prompt string) (string, error) {
	if err := j.precheck(model); err != nil {
		return "", err
	}
	if err := j.checkSize(len(prompt)); err != nil {
		return "", err
	}
	if j.scrubPrompt != nil {
		prompt = j.scrubPrompt(prompt)
		if err := j.checkSize(len(prompt)); err != nil {
			return "", err
		}
	}
	return j.send(ctx, j.buildRequest(model, prompt))
}

// TurnRequest is one structured judge turn (the admission engine's
// JudgeTurnRequest, restated here so this package imports no internal/obs):
// System and Rubric become the system message, Content is sent verbatim as
// its own user message, and Schema, when set, is sent as a json_schema
// response_format.
type TurnRequest struct {
	System  string
	Rubric  string
	Content string
	Schema  []byte
}

// turnSystemPrompt opens a structured turn's system message. Unlike
// judgeSystemPrompt it names no default reply shape: the rubric that follows
// carries the format.
const turnSystemPrompt = "You are a strict evaluation judge. Reply with JSON only, nothing else, in exactly the format the instructions below specify."

// judgeSchemaName names the response_format schema of a structured turn.
const judgeSchemaName = "admission_verdict"

// schemaFallbacks counts structured turns re-sent without the json_schema
// response_format after the endpoint rejected it (a 4xx naming
// response_format). Process-wide; read with SchemaFallbackCount.
var schemaFallbacks atomic.Int64

// SchemaFallbackCount returns how many structured judge turns were re-sent
// without the json_schema response_format.
func SchemaFallbackCount() int64 { return schemaFallbacks.Load() }

// CompleteTurn sends one structured judge turn: the instructions in the
// system message, the judged content alone in the user message, and the
// verdict schema as response_format json_schema. When the endpoint rejects
// the schema with a 4xx that names response_format, it retries ONCE without
// it (counted by SchemaFallbackCount) and remembers that for later turns.
// The same egress guardrails as Complete apply: the rubric and the content
// are each secret-redacted, and an over-limit turn is refused, never cut.
func (j Client) CompleteTurn(ctx context.Context, model string, t TurnRequest) (string, error) {
	if err := j.precheck(model); err != nil {
		return "", err
	}
	system := turnSystemPrompt
	if s := strings.TrimSpace(t.System); s != "" {
		system += "\n\n" + s
	}
	rubric, content := t.Rubric, t.Content
	if err := j.checkSize(len(system) + len(rubric) + len(content)); err != nil {
		return "", err
	}
	if j.scrubPrompt != nil {
		rubric, content = j.scrubPrompt(rubric), j.scrubPrompt(content)
		if err := j.checkSize(len(system) + len(rubric) + len(content)); err != nil {
			return "", err
		}
	}
	if rubric != "" {
		system += "\n\n" + rubric
	}
	req := j.buildTurnRequest(model, system, content)
	if len(t.Schema) > 0 && (j.schemaOff == nil || !j.schemaOff.Load()) {
		withSchema := req
		withSchema.SchemaName, withSchema.Schema = judgeSchemaName, json.RawMessage(t.Schema)
		out, err := j.send(ctx, withSchema)
		var ue *UpstreamError
		if err == nil || !errors.As(err, &ue) || !ue.rejectsResponseFormat() {
			return out, err
		}
		schemaFallbacks.Add(1)
		if j.schemaOff != nil {
			j.schemaOff.Store(true)
		}
	}
	return j.send(ctx, req)
}

// rejectsResponseFormat reports whether the endpoint refused the request
// because of its response_format (a 4xx other than 408/429 whose body names
// it): the structured-output schema is not supported there.
func (e *UpstreamError) rejectsResponseFormat() bool {
	if !e.JudgeRejected() {
		return false
	}
	b := strings.ToLower(e.Body)
	return strings.Contains(b, "response_format") || strings.Contains(b, "json_schema")
}

// send performs one judge request and maps the wire errors.
func (j Client) send(ctx context.Context, req llmwire.Request) (string, error) {
	// A transport error or 5xx is retried up to j.retries additional times with
	// a short backoff (gap-audit §5.3); a 4xx returns at once. The context
	// bounds every attempt and each backoff sleep.
	cl, err := llmwire.NewClient(j.httpc,
		llmwire.WithRetry(llmwire.RetryPolicy{
			Retries: j.retries,
			On:      llmwire.RetryTransport | llmwire.RetryServerError,
			Backoff: judgeRetryBackoff,
		}),
		llmwire.WithMaxResponseBytes(judgeMaxResponseBytes),
		llmwire.WithHeaders(map[string]string{
			"X-SBO-Eval": "true",                     // attribution marker (plan §15 Q4)
			"X-Title":    "superbased-observer eval", // OpenRouter etiquette
		}),
		llmwire.WithRawErrors(),
	)
	if err != nil {
		return "", fmt.Errorf("judge: %w", err)
	}
	out, err := cl.Complete(ctx, j.baseURL, j.hv, req)
	var se *llmwire.StatusError
	var te *llmwire.TransportError
	switch {
	case errors.As(err, &se):
		return "", &UpstreamError{StatusCode: se.StatusCode, Body: truncateJudge(se.Body, 300)}
	case errors.As(err, &te):
		return "", fmt.Errorf("judge: request: %w", te.Err)
	case errors.Is(err, llmwire.ErrNoChoices):
		return "", fmt.Errorf("judge: empty choices in response")
	case errors.Is(err, llmwire.ErrDecode):
		return "", fmt.Errorf("judge: decode response: %s", strings.TrimPrefix(err.Error(), llmwire.ErrDecode.Error()+": "))
	case err != nil:
		return "", fmt.Errorf("judge: %w", err)
	}
	return out.Content, nil
}

// buildRequest renders one judge turn in the wire shape the model's request
// profile needs (profile.go): the chat profile sends max_tokens and
// temperature 0; the reasoning profile sends max_completion_tokens, no
// temperature and a reasoning effort, with a reply cap large enough for the
// reasoning tokens unless config set one.
func (j Client) buildRequest(model, prompt string) llmwire.Request {
	return j.buildTurnRequest(model, judgeSystemPrompt, prompt)
}

// buildTurnRequest is buildRequest with an explicit system message (the
// structured turn sends the rubric there).
func (j Client) buildTurnRequest(model, system, user string) llmwire.Request {
	shape := resolveShape(j.profile, j.effort, model)
	req := shape.Apply(llmwire.Request{
		Model:       model,
		System:      system,
		Messages:    []llmwire.Message{{Role: llmwire.RoleUser, Content: user}},
		MaxTokens:   j.maxTokens,
		Temperature: new(float64),
	})
	if !j.maxTokensSet {
		req.MaxTokens = shape.RaiseReplyCap(req.MaxTokens)
	}
	// num_ctx is an Ollama-specific knob: only a local host understands it, and
	// only a local host tolerates an unknown field (a hosted API would 400), so
	// it is gated on local.
	if j.local && j.numCtx > 0 {
		req.NumCtx = j.numCtx
	}
	return req
}

// UpstreamError is a judge endpoint's error status. Its message keeps the
// "judge: upstream <code>: <body>" text verdict reasons already carry.
type UpstreamError struct {
	StatusCode int
	Body       string
}

func (e *UpstreamError) Error() string {
	return fmt.Sprintf("judge: upstream %d: %s", e.StatusCode, e.Body)
}

// JudgeRejected reports whether the endpoint refused the request itself (a
// 4xx other than 408 Request Timeout and 429 Too Many Requests): a parameter
// the model does not accept, a bad key, an unknown model. Retrying will not
// help; the judge configuration has to change. Admission records such a
// failure as degraded "judge-error" rather than "timeout-failopen" (L-02).
func (e *UpstreamError) JudgeRejected() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500 &&
		e.StatusCode != http.StatusRequestTimeout && e.StatusCode != http.StatusTooManyRequests
}

func truncateJudge(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// EgressScrubbed reports whether a secret-redacting prompt scrub is set (the
// remote-judge guardrail SecureEgress applies).
func (j Client) EgressScrubbed() bool { return j.scrubPrompt != nil }

// MaxPromptBytes returns the prompt cap (0 = uncapped).
func (j Client) MaxPromptBytes() int { return j.maxPromptBytes }

// PromptLimit is MaxPromptBytes under the name the admission engine's
// optional PromptLimiter capability reads: the engine windows the content so
// rubric plus window fits, because Complete refuses an over-limit prompt.
func (j Client) PromptLimit() int { return j.maxPromptBytes }

// Local reports whether the client targets a loopback (no-egress) judge.
func (j Client) Local() bool { return j.local }
