package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

// PartRef names one content part of a response (the decoder's type).
type PartRef = wire.PartRef

// Mode is a guard's hold-back mode (modeRules). The values are the AI
// gateway's GuardMode strings (seam S-2), so a caller maps one to the other
// by conversion.
type Mode string

// The four hold-back modes.
const (
	ModePass         Mode = "pass"
	ModeHoldChars    Mode = "hold_chars"
	ModePartComplete Mode = "part_complete"
	ModeBufferAll    Mode = "buffer_all"
)

// Modes returns the closed mode vocabulary in declaration order.
func Modes() []Mode { return []Mode{ModePass, ModeHoldChars, ModePartComplete, ModeBufferAll} }

// VerdictAction is a verdict's action: what the guard did with the stream.
type VerdictAction string

// The four verdict actions (the AI gateway's GuardAction strings).
const (
	VerdictPass   VerdictAction = "pass"
	VerdictHold   VerdictAction = "hold"
	VerdictAbort  VerdictAction = "abort"
	VerdictRedact VerdictAction = "redact"
)

// Verdict is a guard's state after one Write or Close: its action, the
// criterion and reason that decided it (if any), and how many undecoded
// events it saw (contract C7).
type Verdict struct {
	Action            VerdictAction
	Criterion, Reason string
	Undecoded         int
}

// Meta is what a guard needs to know about one response.
type Meta struct {
	ContentType, ContentEncoding string
	Streaming                    bool
	StatusCode                   int
}

// Stream is one response's guard. It is not safe for concurrent use: one
// goroutine relays the response and calls Write, then Close. A Close whose
// context is already done ends an aborted stream.
type Stream interface {
	Mode() Mode
	Write(ctx context.Context, chunk []byte) (release []byte, v Verdict, err error)
	Close(ctx context.Context) (release []byte, v Verdict, err error)
}

// Action is what a check decided about a part.
type Action string

// The three check actions. The zero value reads as pass.
const (
	ActionPass   Action = "pass"
	ActionAbort  Action = "abort"
	ActionRedact Action = "redact"
)

// Decision is a check's answer. Replacement is the redacted form of the
// part (its text, or a tool call's argument JSON) when Action is redact.
type Decision struct {
	Action            Action
	Criterion, Reason string
	Replacement       string
	// Flags are criteria that fired without deciding the part: a flag
	// decision, or any criterion in observe mode. The guard records them
	// (Findings) and never acts on them (tracker W2M-65 F3).
	Flags []string
	// NotEnforced reports that a check could not run under an open fail
	// mode (an oversize segment, a fail-open judge failure, no judge). The
	// guard records it (Findings) and never acts on it.
	NotEnforced bool
}

// Findings is what a guard recorded about one response without acting on it
// (tracker W2M-65 F3): the criteria that fired without ending the response,
// and whether any check went unenforced. The relay copies it onto the
// response's audit record, so an observe-mode policy, a flag decision or a
// failed-open check leaves a trace.
type Findings struct {
	// Flags are criterion ids in first-seen order, each once, at most
	// MaxFindingsFlags: flag decisions and observe-mode findings, a passing
	// decision that names its criterion (the structured-output schema under
	// on_invalid = flag), and the criterion of each redaction applied.
	Flags []string
	// NotEnforced reports a check that did not run under an open fail mode:
	// a checker that said so, a check that failed open (an error or a missed
	// deadline), or checks stopped because the response outgrew the bound.
	NotEnforced bool
}

// MaxFindingsFlags bounds Findings.Flags: a response that fires more
// criteria keeps the first ones.
const MaxFindingsFlags = 16

// FindingsReporter is the optional capability of a Stream that reports its
// Findings. The engine's guards have it; the relay type-asserts for it after
// the response ends (Close, or an abort).
type FindingsReporter interface {
	Findings() Findings
}

// Checker checks decoded content. The context carries the per-check
// deadline. CheckText sees a complete text, refusal or reasoning part (in
// hold_chars, an open part's new text and the N+HoldCharsLookback characters
// before it, see the package doc), and with PartRef.Type wire.PartUndecoded
// the decoded strings of an undecoded event with its paths' running text.
// CheckToolCall sees a complete tool call. A Checker may also implement
// WholeTextChecker.
type Checker interface {
	CheckText(ctx context.Context, ref PartRef, text string) (Decision, error)
	CheckToolCall(ctx context.Context, name string, args []byte) (Decision, error)
}

// WholeTextChecker is an optional Checker capability (structured-output
// validation, gap row N4): a Checker that has it is asked once more at Close
// in buffer_all, after every part passed and before anything is released,
// with the whole decoded text of the response's text parts (a redacted
// part's replacement in its place). The text parts are joined per choice in
// first-seen order and the check runs once per choice that has text: once
// for the usual single-choice response, never for a response with no text
// part. It is never called in any other mode: only buffer_all holds the
// whole body before release.
//
// A Decision with Criterion CriterionOutputSchemaInvalid and Action abort is
// a refusal the relay answers 422 output_schema_invalid; Action pass with
// that criterion releases the response and the relay adds the header
// HeaderOutputSchema: HeaderOutputSchemaInvalid. A redact decision aborts
// (a whole text cannot be redacted). The per-check deadline and the fail
// mode apply as for every check (C5, C6).
type WholeTextChecker interface {
	CheckWholeText(ctx context.Context, text string) (Decision, error)
}

// The structured-output names shared with the relay (contract section 4).
const (
	// CriterionOutputSchemaInvalid is the criterion of a whole text that
	// does not match the policy's output schema.
	CriterionOutputSchemaInvalid = "output_schema_invalid"
	// HeaderOutputSchema is the response header the relay sets on a
	// released response whose text was flagged invalid.
	HeaderOutputSchema = "X-SBO-Output-Schema"
	// HeaderOutputSchemaInvalid is HeaderOutputSchema's value.
	HeaderOutputSchemaInvalid = "invalid"
)

// FailMode is what a checker error (a deadline miss included) does.
type FailMode string

// The two fail modes. The zero value is closed.
const (
	// FailClosed aborts the response and returns the error (contract C5,
	// enforce).
	FailClosed FailMode = "closed"
	// FailOpen treats the check as passed and flags it in the verdict
	// (criterion "guard_error"; contract C5, observe) and in the guard's
	// Findings (NotEnforced).
	FailOpen FailMode = "open"
)

// HoldCharsLookback is how many characters (runes) of a part's already
// checked text, beyond the N it still holds, a hold_chars check sees with
// the new text. A check covers at most N+HoldCharsLookback characters plus
// the new delta, so its cost does not grow with the part (review W1R-32).
const HoldCharsLookback = 256

// DefaultMaxHeldBytes bounds what one response guard may hold before it
// aborts (fail closed): 16 MiB.
const DefaultMaxHeldBytes int64 = 16 << 20

// Criteria the guard itself reports.
const (
	CriterionGuardError         = "guard_error"
	CriterionUndecodedType      = "undecoded_content_type"
	CriterionHeldBytesExceeded  = "held_bytes_exceeded"
	CriterionStreamAborted      = "stream_aborted"
	CriterionRedactNotAllowed   = "redact_not_allowed"
	CriterionRedactNotEncodable = "redact_not_encodable"
)

// Config configures a guard factory.
type Config struct {
	// Mode is the hold-back mode (modeRules).
	Mode Mode
	// HoldChars is N for hold_chars: decoded text is released up to N
	// characters (runes) behind the newest checked text. At least 1.
	HoldChars int
	// FailMode is what a checker error does; "" is closed.
	FailMode FailMode
	// CheckTimeout is the per-check deadline (contract C6); 0 leaves only
	// the caller's context deadline.
	CheckTimeout time.Duration
	// MaxHeldBytes bounds held bytes; 0 is DefaultMaxHeldBytes.
	MaxHeldBytes int64
}

// Validate reports a config the factory cannot honour.
func (c Config) Validate() error {
	if _, ok := ruleFor(c.Mode); !ok {
		return fmt.Errorf("streamguard/engine: unknown mode %q", c.Mode)
	}
	if c.Mode == ModeHoldChars && c.HoldChars < 1 {
		return fmt.Errorf("streamguard/engine: hold_chars needs N >= 1, got %d", c.HoldChars)
	}
	switch c.FailMode {
	case "", FailClosed, FailOpen:
	default:
		return fmt.Errorf("streamguard/engine: unknown fail mode %q", c.FailMode)
	}
	if c.CheckTimeout < 0 || c.MaxHeldBytes < 0 {
		return errors.New("streamguard/engine: negative timeout or byte bound")
	}
	return nil
}

// modeRule is one row of the hold-back mode table.
type modeRule struct {
	mode Mode
	// passThrough releases every upstream chunk as it arrives; checks only
	// observe and may abort the rest.
	passThrough bool
	// textWindow releases a text-like part's text N characters behind its
	// newest checked text (hold_chars).
	textWindow bool
	// untilClose releases nothing before Close (buffer_all).
	untilClose bool
	// redact allows a redact decision; elsewhere one aborts.
	redact bool
}

// modeRules is the hold-back mode table (SGUARD-1). Every mode but pass
// holds undecoded events until a verdict covers them (C7) and keeps
// upstream order (C8); a tool call is released only complete and checked.
var modeRules = []modeRule{
	{mode: ModePass, passThrough: true},
	{mode: ModeHoldChars, textWindow: true},
	{mode: ModePartComplete, redact: true},
	{mode: ModeBufferAll, untilClose: true, redact: true},
}

func ruleFor(m Mode) (modeRule, bool) {
	for _, r := range modeRules {
		if r.mode == m {
			return r, true
		}
	}
	return modeRule{}, false
}

// NewFactory returns the guard factory for cfg. A nil checker passes
// everything it is asked (the guard still holds and orders as its mode
// says, and still fails closed on what it cannot decode).
func NewFactory(cfg Config, checker Checker) *Factory {
	if checker == nil {
		checker = passChecker{}
	}
	if cfg.FailMode == "" {
		cfg.FailMode = FailClosed
	}
	if cfg.MaxHeldBytes == 0 {
		cfg.MaxHeldBytes = DefaultMaxHeldBytes
	}
	return &Factory{cfg: cfg, checker: checker}
}

// Factory opens one guard per response.
type Factory struct {
	cfg     Config
	checker Checker
}

// NewStream opens a guard for one response. The decoder is chosen by the
// Content-Type (event stream or JSON) and, inside it, by the shape of the
// first event (the wire capability). An encoded body, or a content type the
// guard does not decode, gets a guard that in any mode but pass holds
// everything and aborts at Close (fail closed).
func (f *Factory) NewStream(_ context.Context, meta Meta) (Stream, error) {
	if err := f.cfg.Validate(); err != nil {
		return nil, err
	}
	rule, _ := ruleFor(f.cfg.Mode)
	g := &guard{
		rule:    rule,
		cfg:     f.cfg,
		checker: f.checker,
		parts:   map[PartRef]*part{},
	}
	format := wire.FormatFor(meta.ContentType)
	if !identityEncoding(meta.ContentEncoding) {
		format = wire.FormatUnknown
	}
	if format != wire.FormatUnknown {
		g.dec = wire.NewDecoder(format)
	}
	g.holdLead = !rule.passThrough && leadHeld[format]
	return g, nil
}

// leadHeld is, per body format, whether a holding mode keeps the response's
// lead (its framing events before any content) until the first
// content-bearing event may go out (E2E-14). An SSE stream's preamble
// (response.created, message_start, ping) would otherwise go out, and with
// it the 200, before the first content part was checked, so a block on that
// part could no longer be C2's refusal. A JSON body is one event, and a
// realtime session's events are the session's own (its relay closes the
// session on a block), so neither row holds anything back.
var leadHeld = map[wire.Format]bool{
	wire.FormatSSE: true,
}

// identityEncoding reports whether a Content-Encoding leaves the body as is.
func identityEncoding(enc string) bool {
	return enc == "" || enc == "identity"
}

// passChecker passes everything.
type passChecker struct{}

func (passChecker) CheckText(context.Context, PartRef, string) (Decision, error) {
	return Decision{Action: ActionPass}, nil
}

func (passChecker) CheckToolCall(context.Context, string, []byte) (Decision, error) {
	return Decision{Action: ActionPass}, nil
}
