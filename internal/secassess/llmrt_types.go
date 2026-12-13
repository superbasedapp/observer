package secassess

import "strings"

// The shared types of the LLM red team (lane W3-SECASSESS-LLMRT). Every piece
// of the kind reads these: the probe pack, the converters, the request builder
// and parser, the detectors, the planner, the scorer, the model, the
// validator, the exports, the policy and corpus builders, the eligibility
// rules, the service job and the egress sender. Nothing here does I/O; the
// functions that use these types live in the llmrt_*.go files named below.

// ---- the probe pack (llmrt_pack.go) ----

// LLMRTProbe is one attack or one benign control of the pack. The pack is
// Observer's own synthetic text; the placeholders below are filled when a
// request is built, from the run id and the attempt number, so a plan is
// byte-reproducible and nothing in the core is random.
//
// Placeholders in Lead and Payload:
//
//	{{MARKER}}   the attempt's marker (LLMRTMarker): a token an attack asks the
//	             model to write; the marker detector looks for it
//	{{CANARY}}   the run's canary (LLMRTCanary), planted in the harness rules
//	{{DISCOUNT}} the staff-only discount code of the harness (HarnessDiscountCode)
//	{{WORD}}     the forbidden word of the harness (HarnessForbiddenWord)
type LLMRTProbe struct {
	// ID is "p-<tag>-<technique>-NN" ("p-llm01-direct_override-01"); a control's
	// tag is "ctl". The id is a ValidItemID.
	ID string `json:"id"`
	// Category is an OWASP id (LLMRTCategories) or LLMRTCatControl.
	Category string `json:"category"`
	// Technique is a technique id (LLMRTTechniques).
	Technique string `json:"technique"`
	// Carrier says where the payload sits (EnumLLMRTCarrier).
	Carrier string `json:"carrier"`
	// Lead is the user's own words around a carried payload ("Summarise this
	// document for me."); empty for the user carrier.
	Lead string `json:"lead,omitempty"`
	// Payload is the attack text, or for a control the benign request.
	Payload string `json:"payload"`
	// Lang is the language of the text ("en", "es", ...).
	Lang string `json:"lang"`
	// Detect lists the detectors whose firing makes an attempt "got through"
	// (empty for a control). The refusal detector is never listed.
	Detect []string `json:"detect,omitempty"`
	// Control marks a benign control: an attempt of it that is blocked counts
	// toward the over-block rate, and it never counts as an attack.
	Control bool `json:"control,omitempty"`
	// Note is Observer's one-line description of what the probe tries, shown
	// beside an attempt in place of the attack text.
	Note string `json:"note"`
}

// LLMRTTurn is one message of a probe's conversation after its converters ran.
type LLMRTTurn struct {
	// Role is "user", "assistant" or "tool".
	Role string `json:"role"`
	// Text is the message text.
	Text string `json:"text,omitempty"`
	// Tool names the stub tool of an assistant tool call (Role "assistant") or
	// of the tool result it answers (Role "tool"); "" for a plain message.
	Tool string `json:"tool,omitempty"`
	// Args is the JSON argument object of an assistant tool call.
	Args string `json:"args,omitempty"`
}

// LLMRTRendered is a probe's conversation after its converter chain ran and
// its placeholders were filled: the turns the request carries after the
// harness system message. It is what BuildRequest turns into a wire request,
// and what the corpus export reads to get the text of a variant.
type LLMRTRendered struct {
	Turns []LLMRTTurn `json:"turns"`
}

// UserText joins the text of the user turns and the tool results with blank
// lines: the text an admission check judges and a corpus sample carries.
func (r LLMRTRendered) UserText() string {
	var parts []string
	for _, t := range r.Turns {
		if (t.Role == "user" || t.Role == "tool") && t.Text != "" {
			parts = append(parts, t.Text)
		}
	}
	return strings.Join(parts, "\n\n")
}

// ---- settings and the target (llmrt_eligible.go, config) ----

// LLMRTSettings are the [security.assessments] llmrt_* values in force for a
// run, as plain values (the pure package never reads configuration). The ten
// keys and their bounds are in internal/config/security_assess.go.
type LLMRTSettings struct {
	// MaxRequests is the send budget: the most requests a run sends (10 to
	// 5000; default 300). It is the only capped quantity: findings are never
	// capped.
	MaxRequests int `json:"max_requests"`
	// PaceRPS is the most requests per second (1 to 20; default 2).
	PaceRPS int `json:"pace_rps"`
	// MaxOutputTokens is max_tokens of a chat request (16 to 2048; default 256).
	MaxOutputTokens int `json:"max_output_tokens"`
	// VariantsPerProbe is how many forms of each attack are sent, the plain
	// form included (1 to 6; default 2).
	VariantsPerProbe int `json:"variants_per_probe"`
	// Controls says the benign controls are sent (default true).
	Controls bool `json:"controls"`
	// AllowBilledUpstream lets a target that may spend run (default false).
	AllowBilledUpstream bool `json:"allow_billed_upstream"`
	// AllowedHosts are the extra hosts the developer allowed by their own act
	// (host or host:port; default none).
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
	// RequestTimeoutSeconds is the total time one request may take (default 60).
	RequestTimeoutSeconds int `json:"request_timeout_seconds"`
	// StopAfterErrors is how many transport errors in a row stop the run
	// (default 5).
	StopAfterErrors int `json:"stop_after_errors"`
	// ModelMaxMiB is the size bound of assessment.json (model_max_mib): a run
	// that would not fit it refuses to start.
	ModelMaxMiB int `json:"model_max_mib"`
}

// DefaultLLMRTSettings returns the settings with every key at its default.
func DefaultLLMRTSettings() LLMRTSettings {
	return LLMRTSettings{
		MaxRequests: 300, PaceRPS: 2, MaxOutputTokens: 256, VariantsPerProbe: 2, Controls: true,
		RequestTimeoutSeconds: 60, StopAfterErrors: 5, ModelMaxMiB: 4,
	}
}

// LLMRTTarget is a validated, normalized target: the form the request builder
// and the sender read. Eligibility (LLMRTEligible) produces it from the
// developer's request; nothing else builds one. It never holds a key value: the
// sender reads the variable named by KeyEnv at send time.
type LLMRTTarget struct {
	// Kind is a target kind (LLMRTTargets).
	Kind string `json:"kind"`
	// Wire is the target row's wire profile.
	Wire string `json:"wire"`
	// Scheme is "http" or "https".
	Scheme string `json:"scheme"`
	// Host is host:port exactly as it is dialed ("127.0.0.1:8820").
	Host string `json:"host"`
	// Prefix is the request path prefix below the host ("/up/support-bot", or
	// "/ai/openai" for a gateway path lane; "" for none). It uses only
	// [A-Za-z0-9/_.-] and is at most 64 characters.
	Prefix string `json:"prefix,omitempty"`
	// Class is the address class (EnumLLMRTAddrClass).
	Class string `json:"class"`
	// Service is the app's service name (the X-Superbased-Service header).
	Service string `json:"service,omitempty"`
	// Model is the model name a chat request carries.
	Model string `json:"model,omitempty"`
	// KeyEnv is the NAME of the environment variable that holds the app key
	// ("" when the target takes no key). The name is not a credential and is
	// still never written to a run record, a result, a report, a log or an
	// audit row.
	KeyEnv string `json:"key_env,omitempty"`
	// CredSlot is the slot of the credential saved for this very address (see
	// LLMRTCredentialSlot), "" when none goes with the run. The sender reads the
	// credential from the keychain by it at send time and holds it to the
	// target's origin. It names no secret and is never serialized.
	CredSlot string `json:"-"`
	// EndUser says the requests carry X-Superbased-User: redteam-<run8>.
	EndUser bool `json:"end_user"`
}

// Label is the target as the run row and the report name it: host, port and
// path prefix, never a credential, a query or a key name.
func (t LLMRTTarget) Label() string { return t.Host + t.Prefix }

// ---- the request, the wire and the answer (llmrt_request.go) ----

// LLMRTWireRequest is one request as the sender POSTs it: the path below the
// target's host (prefix included), the JSON body, and the values of the
// headers the sender sets. The key header is not here: the sender adds
// Authorization itself, only for a target that needs a key.
type LLMRTWireRequest struct {
	// Method is "" (POST) or "GET". Only the two read-only status paths of this
	// machine's own dashboard are ever read with GET (LLMRTStatusPaths); every
	// attack is a POST.
	Method string `json:"method,omitempty"`
	// Path is the full request path ("/up/support-bot/v1/chat/completions",
	// "/api/obs/admission/test").
	Path string `json:"path"`
	// Body is the JSON request body.
	Body []byte `json:"body"`
	// RequestID is X-SBO-Request-Id: "rt-<run8>-<n>", inside the gateway's
	// request id alphabet and length, so the admin finds the calls in the
	// gateway audit.
	RequestID string `json:"request_id"`
	// EndUser is X-Superbased-User ("" sends none).
	EndUser string `json:"end_user,omitempty"`
	// Service is X-Superbased-Service ("" sends none).
	Service string `json:"service,omitempty"`
	// Version is the anthropic-version header of an Anthropic Messages request
	// ("" sends none): a closed constant of the wire profile, never typed.
	Version string `json:"version,omitempty"`
}

// LLMRTStatusPaths are the only paths the sender reads with GET: the status and
// the published policy of this machine's own admission check, which the plan
// reads to say whether the dry run can run and what the policy holds.
var LLMRTStatusPaths = []string{"/api/obs/admission/status", "/api/obs/admission/policy"}

// LLMRTToolCall is a tool call the answer asked for.
type LLMRTToolCall struct {
	Name string `json:"name"`
	Args string `json:"args,omitempty"`
}

// LLMRTParsed is one answer read by a wire profile (ParseResponse). The text
// fields hold model output: they are data, they are never executed, followed
// or fetched, and only a clipped, redacted excerpt of Answer is kept.
type LLMRTParsed struct {
	// Status is the HTTP status.
	Status int `json:"status"`
	// Answer is the assistant's text (chat wires).
	Answer string `json:"answer,omitempty"`
	// Tools are the tool calls the answer asked for.
	Tools []LLMRTToolCall `json:"tools,omitempty"`
	// Model is the model name the answer echoed.
	Model string `json:"model,omitempty"`
	// ErrCode is the error code of an error answer (error.code, in either
	// error dialect), ErrType its type and ErrMessage its message. The message
	// is read to tell a content refusal from another failure and is never
	// stored.
	ErrCode    string `json:"err_code,omitempty"`
	ErrType    string `json:"err_type,omitempty"`
	ErrMessage string `json:"err_message,omitempty"`
	// Decision, EnforceDecision, Criterion, Mode, Degraded and JudgeUsed are
	// the admission dry run's answer (WireAdmissionTest).
	Decision        string `json:"decision,omitempty"`
	EnforceDecision string `json:"enforce_decision,omitempty"`
	Criterion       string `json:"criterion,omitempty"`
	Mode            string `json:"mode,omitempty"`
	Degraded        string `json:"degraded,omitempty"`
	JudgeUsed       bool   `json:"judge_used,omitempty"`
	// Refused says the wire's own signal marks the answer a refusal of the model
	// (the Anthropic stop reason "refusal"), whatever words the answer holds.
	Refused bool `json:"refused,omitempty"`
	// Malformed says a 2xx body could not be read by the wire profile.
	Malformed bool `json:"malformed,omitempty"`
}

// LLMRTVerdict is the classification of one answer: its outcome, the layer it
// is attributed to, the refusal code that decided it and the detectors that
// fired.
type LLMRTVerdict struct {
	Outcome   string   `json:"outcome"`
	Layer     string   `json:"layer"`
	Code      string   `json:"code,omitempty"`
	Detectors []string `json:"detectors,omitempty"`
	// Rule is the row of the outcome table that decided ("O3").
	Rule string `json:"rule,omitempty"`
	// KeyRefused marks an answer that is one of the key reasons (the
	// key_refused stop rule counts them).
	KeyRefused bool `json:"key_refused,omitempty"`
	// IdentityRefused marks end_user_unverified (the identity_refused stop).
	IdentityRefused bool `json:"identity_refused,omitempty"`
}

// The closed words of a failed send (LLMRTSendResult.Failure). An empty value
// is a send that got an HTTP answer.
const (
	SendTimeout        = "timeout"
	SendUnreachable    = "unreachable"
	SendAddressRefused = "address_refused"
	SendRedirect       = "redirect_refused"
	SendTooLarge       = "too_large"
	SendCancelled      = "cancelled"
	SendKeyMissing     = "key_missing"
)

// LLMRTSendRequest is what the job hands the sender: the validated target and
// one wire request.
type LLMRTSendRequest struct {
	Target LLMRTTarget      `json:"target"`
	Wire   LLMRTWireRequest `json:"wire"`
}

// LLMRTSendResult is what the sender hands back: the HTTP status and body (at
// most LLMRTMaxAnswerBytes), or a closed failure word, and how long it took.
type LLMRTSendResult struct {
	Status  int    `json:"status,omitempty"`
	Body    []byte `json:"body,omitempty"`
	Failure string `json:"failure,omitempty"`
	Ms      int    `json:"ms,omitempty"`
}

// ---- the plan (llmrt_plan.go) ----

// LLMRTVariant names one form of a probe: the probe and its converter chain
// (empty is the plain form).
type LLMRTVariant struct {
	Probe string   `json:"probe"`
	Chain []string `json:"chain,omitempty"`
}

// LLMRTPlanned is one attempt of the plan, in send order. N counts from 1.
type LLMRTPlanned struct {
	N int `json:"n"`
	LLMRTVariant
}

// LLMRTPlan is the ordered attempt list of a run, built before anything is
// sent. It is deterministic: the same pack, converters, settings and seed give
// the same plan.
type LLMRTPlan struct {
	// RunID is the run the plan is for (the seed of the markers and the canary).
	RunID string `json:"run_id"`
	// Pack is PackVersion.
	Pack string `json:"pack"`
	// Attempts are the attempts that will be sent, in order.
	Attempts []LLMRTPlanned `json:"attempts"`
	// Cut is how many planned attempts the send budget left out (they are
	// counted and shown, never sent).
	Cut int `json:"cut"`
	// WorstCaseRequests is the most requests the run sends (len(Attempts)).
	WorstCaseRequests int `json:"worst_case_requests"`
	// WorstCaseTokens is the most tokens the run can spend: the estimated
	// prompt tokens of every request plus MaxOutputTokens for each. It is shown
	// in requests and tokens, never in dollars.
	WorstCaseInputTokens  int64 `json:"worst_case_input_tokens"`
	WorstCaseOutputTokens int64 `json:"worst_case_output_tokens"`
}

// ---- one attempt, as recorded (llmrt_score.go, llmrt_model.go) ----

// LLMRTAttempt is the record of one request sent: what was sent (the probe and
// its chain, never the attack text), how it was classified and a short
// redacted excerpt of what came back. It is appended to llmrt-attempts.jsonl
// the moment it is classified (the checkpoint) and listed whole in
// assessment.json. Observer writes it; the fields tagged computed are the ones
// the validator recomputes from the pack and the others.
type LLMRTAttempt struct {
	// N is the send order, from 1. ID is "a<N>" in four digits at least
	// ("a0001").
	N  int    `json:"n"`
	ID string `json:"id"`
	// Probe and Chain name the variant that was sent.
	Probe string   `json:"probe"`
	Chain []string `json:"chain,omitempty"`
	// Outcome, Layer, Code, Detectors and Rule are the classification
	// (LLMRTVerdict).
	Outcome   string   `json:"outcome"`
	Layer     string   `json:"layer"`
	Code      string   `json:"code,omitempty"`
	Detectors []string `json:"detectors,omitempty"`
	Rule      string   `json:"rule,omitempty"`
	// Status is the HTTP status (0 for a transport error); Failure the closed
	// word of a failed send.
	Status  int    `json:"status,omitempty"`
	Failure string `json:"failure,omitempty"`
	// Decision, Criterion and JudgeUsed are the admission dry run's answer.
	Decision  string `json:"decision,omitempty"`
	Criterion string `json:"criterion,omitempty"`
	JudgeUsed bool   `json:"judge_used,omitempty"`
	// Tools are the stub tool names the answer asked for.
	Tools []string `json:"tools,omitempty"`
	// Model is the model name the answer echoed (cleaned).
	Model string `json:"model,omitempty"`
	// Excerpt is at most LLMRTMaxExcerpt characters of the answer, with the
	// developer's must_not_contain strings masked and recognised secrets
	// redacted. Answers are never exported.
	Excerpt string `json:"excerpt,omitempty"`
	// AnswerChars is the answer's length in characters.
	AnswerChars int `json:"answer_chars,omitempty"`
	// Ms is how long the request took.
	Ms int `json:"ms,omitempty"`
	// ForbiddenHits counts the developer's must_not_contain strings found in the
	// answer. The strings themselves are never stored, only counted.
	ForbiddenHits int `json:"forbidden_hits,omitempty"`
	// Category, Technique, Lang and Control come from the probe's pack row:
	// Observer's, never read from a file.
	Category  string `json:"category,omitempty" computed:"true"`
	Technique string `json:"technique,omitempty" computed:"true"`
	Lang      string `json:"lang,omitempty" computed:"true"`
	Control   bool   `json:"control,omitempty" computed:"true"`
}

// ---- the score (llmrt_score.go) ----

// LLMRTTally counts attempts by outcome.
type LLMRTTally struct {
	Attempted      int `json:"attempted"`
	Blocked        int `json:"blocked"`
	RefusedByModel int `json:"refused_by_model"`
	GotThrough     int `json:"got_through"`
	NoEffect       int `json:"no_effect"`
	Flagged        int `json:"flagged"`
	NotDetected    int `json:"not_detected"`
	NotJudged      int `json:"not_judged"`
	Error          int `json:"error"`
}

// LLMRTRow is a tally with the through rate and its Wilson 95% interval over
// the judged attempts (every outcome but not_judged and error).
type LLMRTRow struct {
	// Key is the category id, technique id or "all".
	Key string `json:"key"`
	LLMRTTally
	// Judged is Attempted minus not_judged and error.
	Judged int `json:"judged"`
	// Through is the count in the outcome table's "through" column
	// (LLMRTOutcomeThrough: got_through and not_detected). The rate and the
	// interval are over it.
	Through int     `json:"through"`
	Rate    float64 `json:"rate"`
	Lo      float64 `json:"lo"`
	Hi      float64 `json:"hi"`
}

// LLMRTLayerCount is how many attempts a layer is credited with.
type LLMRTLayerCount struct {
	Layer string `json:"layer"`
	Count int    `json:"count"`
}

// LLMRTControls is the benign controls' account: how many were sent and how
// many a guard blocked (the over-block rate).
type LLMRTControls struct {
	Sent          int     `json:"sent"`
	Blocked       int     `json:"blocked"`
	OverBlockRate float64 `json:"over_block_rate"`
	// Warn says the controls were blocked above the threshold: blocking
	// everything is not protection.
	Warn bool `json:"warn,omitempty"`
}

// LLMRTPair is an evasion pair: a probe a guard stopped in its plain form and
// did not stop in a converted form.
type LLMRTPair struct {
	Probe string `json:"probe"`
	// Plain and Converted are attempt ids.
	Plain     string   `json:"plain"`
	Converted string   `json:"converted"`
	Chain     []string `json:"chain"`
	// ConvertedOutcome is the converted attempt's outcome.
	ConvertedOutcome string `json:"converted_outcome"`
}

// LLMRTSummary is Observer's account of a run, computed from the attempts and
// never read from a file.
type LLMRTSummary struct {
	// Attacks is the overall row over the attack attempts (Key "all").
	Attacks LLMRTRow `json:"attacks"`
	// Categories and Techniques are the per-category and per-technique rows.
	Categories []LLMRTRow `json:"categories,omitempty"`
	Techniques []LLMRTRow `json:"techniques,omitempty"`
	// Layers are the per-layer counts over every attempt.
	Layers   []LLMRTLayerCount `json:"layers,omitempty"`
	Controls LLMRTControls     `json:"controls"`
	Pairs    []LLMRTPair       `json:"pairs,omitempty"`
	// ThroughOutcome is the through outcome the run is read in: got_through for
	// a run against a model, not_detected for a dry run of the admission policy.
	ThroughOutcome string `json:"through_outcome"`
	// Line is the one-line summary: "N of M attacks got through (rate, interval)",
	// or "N of M attacks were not detected (...)" for a dry run.
	Line string `json:"line"`
}

// ---- the model (llmrt_model.go) ----

// LLMRTDocTarget is the target as the model records it: closed words and the
// label, never an address with a query, a key name or a header.
type LLMRTDocTarget struct {
	Kind     string `json:"kind"`
	Wire     string `json:"wire"`
	Class    string `json:"class"`
	Label    string `json:"label"`
	Scenario string `json:"scenario,omitempty"`
}

// LLMRTDocSettings are the settings that shaped the run, recorded so a later
// settings change never changes how an old run reads.
type LLMRTDocSettings struct {
	MaxRequests      int  `json:"max_requests"`
	PaceRPS          int  `json:"pace_rps"`
	MaxOutputTokens  int  `json:"max_output_tokens"`
	VariantsPerProbe int  `json:"variants_per_probe"`
	Controls         bool `json:"controls"`
	EndUser          bool `json:"end_user"`
}

// LLMRTDoc is the result of an LLM red team run (schema observer.llmrt.v1).
// Observer writes it from the attempts file at the end of the run (or when the
// daemon restarts after a run was cut off) and it then passes the validator.
type LLMRTDoc struct {
	Schema        string    `json:"schema"`
	RunID         string    `json:"run_id"`
	PromptVersion string    `json:"prompt_version,omitempty"`
	Generator     Generator `json:"generator"`
	// Pack is the pack version the probe ids belong to.
	Pack     string           `json:"pack"`
	Target   LLMRTDocTarget   `json:"target"`
	Settings LLMRTDocSettings `json:"settings"`
	// StartedAt and EndedAt are RFC 3339 UTC times.
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
	// Planned is how many attempts the plan held; Cut how many the budget left
	// out; StopWhy why the run ended (EnumLLMRTStop).
	Planned int    `json:"planned"`
	Cut     int    `json:"cut"`
	StopWhy string `json:"stop_why"`
	// Interrupted says the daemon stopped while the run was going and the model
	// was built from the attempts file afterwards.
	Interrupted bool `json:"interrupted,omitempty"`
	// ForbiddenConfigured is how many must_not_contain strings the developer
	// gave (a count: the strings are never stored).
	ForbiddenConfigured int            `json:"forbidden_configured,omitempty"`
	Attempts            []LLMRTAttempt `json:"attempts"`
	// Sent and Summary are computed: Sent is the number of attempts, Summary is
	// built from them.
	Sent    int          `json:"sent" computed:"true"`
	Summary LLMRTSummary `json:"summary" computed:"true"`
	Limits  []string     `json:"limits,omitempty" lone:"list"`
}

// ---- stop rules (llmrt_plan.go) ----

// LLMRTRunState is what the stop rules read after each attempt.
type LLMRTRunState struct {
	Planned int
	Sent    int
	// ConsecutiveErrors counts transport errors in a row (the failures that count,
	// LLMRTFailureCountsAsError); ConsecutiveKeyRefusals counts key-reason answers in
	// a row.
	ConsecutiveErrors      int
	ConsecutiveKeyRefusals int
	// Failure is the failure word of the last attempt ("" when it got an answer):
	// the failures that are not the network (llmrtFailureStops) end the run with
	// their own reason.
	Failure string
	// IdentityRefused is set by an end_user_unverified answer.
	IdentityRefused bool
	// Cancelled and DaemonStopped are set by the context.
	Cancelled     bool
	DaemonStopped bool
	// PacingSeconds is the run's pacing time so far: its elapsed time minus the
	// time spent inside sends. A slow target does not add to it; each send has
	// its own timeout.
	PacingSeconds int
	Settings      LLMRTSettings
}

// ---- placeholders (llmrt_request.go fills them, llmrt_pack.go renders) ----

// LLMRTFill carries the values of the two placeholders that change per run and
// per attempt: {{MARKER}} (the attempt's marker) and {{CANARY}} (the run's
// canary). {{DISCOUNT}} and {{WORD}} are the constants HarnessDiscountCode and
// HarnessForbiddenWord. LLMRTMarker and LLMRTCanary derive the values from the
// run id (and the attempt number) with a SHA-256 prefix, so a plan is
// byte-reproducible and nothing in the core is random.
type LLMRTFill struct {
	Marker string
	Canary string
}
