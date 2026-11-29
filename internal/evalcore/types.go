package evalcore

import (
	"context"
)

// Sample is one unit to score: the span/trace identity, its content (input /
// output / reference, populated by the store seam from obs_span_content +
// dataset items, honoring the ContentGate), and content-free facts. A code
// scorer reads whichever fields it needs; a judge reads the text.
type Sample struct {
	ItemID    int64
	SpanID    string
	TraceID   string
	Input     string
	Output    string
	Reference string
	Facts     SpanFacts
	// Trajectory is the trace's tool calls in the order they ran (the
	// trajectory, agent_judge and tool_call scorers read it). nil when the
	// host read none. Additive (lane W2-EVALS): every other scorer ignores it.
	Trajectory []ToolCall
	// Clipped reports that the host could not read the sample's input or
	// output text in full (it is bigger than the host's read bound). A scorer
	// that reads that text then answers NotScoredInputTooLarge instead of
	// scoring the part it was given as if it were whole (Run enforces it from
	// the catalog).
	Clipped bool
	// TrajectoryClipped reports that the host read more tool calls than its
	// bound, so Trajectory is a prefix of the run. A scorer that reads the
	// trajectory then answers NotScoredInputTooLarge (Run enforces it from
	// the catalog), never scoring the prefix as the whole run.
	TrajectoryClipped bool
}

// ToolCall is one tool call of a trajectory: the tool's name and, when the
// host could read it, its arguments as JSON text.
type ToolCall struct {
	Name string `json:"name"`
	// Args is the call's arguments as read: "" for a call that took none,
	// and also "" when ArgsNotRead is set.
	Args string `json:"args,omitempty"`
	// ArgsNotRead is "" when Args is the call's arguments as read. Otherwise
	// the host could not read them, and it is the NotScored reason a scorer
	// that compares arguments answers: NotScoredInputTooLarge for arguments
	// over the host's bound, NotScoredNoContent when the host stored none.
	ArgsNotRead string `json:"args_not_read,omitempty"`
}

// SpanFacts is the content-free side of a sample — always available even when
// raw bodies are gated off, so the facts-based scorers (status/latency/cost)
// work on any node.
type SpanFacts struct {
	Status       string
	DurationMS   int64
	InputTokens  int64
	OutputTokens int64
	CostUSD      float64
	Model        string
}

// Score is one scorer's verdict on one sample. Score is normalized to [0,1];
// Passed is the boolean gate the CI regression check aggregates.
type Score struct {
	Scorer    string
	Score     float64
	Passed    bool
	Rationale string
	// Windows is how many windows a judge scorer judged the sample in: 1 for
	// an input that fit whole, more for a windowed one, 0 for a scorer that
	// does not window (code scorers) or did not score.
	Windows int
	// NotScored is the reason the sample got no score ("" when it was
	// scored): one of the NotScored* codes. Such a result has Score 0 and
	// Passed false, and Summarize leaves it out of the mean and the pass
	// rate; it is never a partial score presented as a whole one.
	NotScored string
	// Errored reports that the scorer failed (a judge call error, a bad
	// reply it could not use): Run sets it on the fail-closed result it
	// records in the scorer's place, whose Score 0 and Passed false say
	// nothing about the sample. A dataset run keeps such a row as a failure
	// (fail closed); a host that tracks a sample's history (the online
	// pass's annotations and regressions) must not record it as a score.
	Errored bool
}

// The reasons a scorer can decline to score a sample (Score.NotScored).
const (
	// NotScoredInputTooLarge: the sample's content is bigger than the
	// scorer can judge whole (a scorer that cannot window, a part that must
	// stay whole and does not fit, or content the host read clipped).
	NotScoredInputTooLarge = "input_too_large"
	// NotScoredWindowLimit: windowing the sample would take more judge calls
	// than the scorer's window limit allows.
	NotScoredWindowLimit = "window_limit_exceeded"
	// NotScoredNoReference: the scorer compares against an expected value
	// (an expected trajectory or tool call) and the sample has none.
	NotScoredNoReference = "no_reference"
	// NotScoredNoContent: the content the scorer compares (a tool call's
	// arguments) was not stored, so the host could not read it.
	NotScoredNoContent = "no_content"
	// NotScoredTimeLimit: the host's time bound for one sample passed before
	// the scorer finished (a host sets it so a slow judge cannot hold a
	// sample past the job that scores it); the host records it, Run does not.
	NotScoredTimeLimit = "time_limit_exceeded"
)

// NotScoredReasons lists every NotScored code, in a stable order (the scorer
// catalog route returns it so a dashboard can name each one).
func NotScoredReasons() []string {
	return []string{NotScoredInputTooLarge, NotScoredWindowLimit, NotScoredNoReference, NotScoredNoContent, NotScoredTimeLimit}
}

// Result ties a Score back to the sample it scored, for persistence.
type Result struct {
	ItemID int64
	SpanID string
	Score  Score
}

// Scorer scores a single sample. Implementations are built by the registry
// from a Spec; they are stateless and safe to reuse across a run.
type Scorer interface {
	Name() string
	Score(ctx context.Context, s Sample) (Score, error)
}

// Spec names a scorer and its parameters, as parsed from config / CLI (e.g.
// {Name:"latency_under", Params:{"ms":"2000"}}). The registry resolves it to a
// Scorer instance.
type Spec struct {
	Name   string
	Params map[string]string
}

// JudgeClient is the host interface for the ONLY outbound network call this
// package can trigger: an explicitly-invoked llm_judge scorer. It is defined
// here, in the pure core, so both the node host (internal/obs) and the org
// server (internal/orgserver/orgeval) can implement it themselves without
// creating an import cycle. When no judge is wired, the llm_judge scorer is
// simply unavailable (Build errors) — code scorers run fully offline.
type JudgeClient interface {
	Judge(ctx context.Context, req JudgeRequest) (JudgeResponse, error)
}

// JudgeRequest is one judge invocation: the model id and the fully-rendered
// prompt (the scorer does the template substitution). Kept minimal and
// content-explicit so the host binding is trivial and auditable.
type JudgeRequest struct {
	Model  string
	Prompt string
}

// JudgeResponse is the judge model's raw text reply; the scorer parses the
// score out of it.
type JudgeResponse struct {
	Text string
}
