package platformassistant

import (
	"errors"
	"fmt"
	"math"

	"github.com/marmutapp/superbased-observer/internal/reserve"
)

// WorstCase is what the chat turn knows before it runs: the size of its
// first prompt (the contract, the tool specs and the conversation, in bytes)
// and the tool rounds it asks for. Every later call of the turn grows from
// that prompt, so the meter bounds each call at the prompt bound instead.
type WorstCase struct {
	// PromptBytes is the first provider call's prompt size in bytes.
	PromptBytes int
	// Rounds is the tool rounds the turn asks for; the meter lowers it to
	// Settings.MaxRounds and the turn must run with Hold.Terms.MaxRounds.
	Rounds int
}

// bytesPerToken is the conservative prompt-size divisor (the harness
// gateway's and intelplatform.Estimate's): dividing by three over-counts
// tokens, the safe direction for a reservation.
const bytesPerToken = 3

// PromptTokens is the over-estimate of w's first prompt in tokens.
func (w WorstCase) PromptTokens() int64 {
	if w.PromptBytes <= 0 {
		return 0
	}
	return int64((w.PromptBytes + bytesPerToken - 1) / bytesPerToken)
}

// rounds is the turn's round budget under s: w.Rounds, 0 meaning the
// setting, never above s.MaxRounds.
func (w WorstCase) rounds(s Settings) int {
	if w.Rounds <= 0 || w.Rounds > s.MaxRounds {
		return s.MaxRounds
	}
	return w.Rounds
}

// EstimateUSD is the worst-case cost of a turn of rounds tool rounds under
// s: rounds+1 provider calls (one per round and the closing answer), each
// at the prompt bound priced at the dearer of input and a cache write, plus
// the whole output cap.
func EstimateUSD(s Settings, rounds int) float64 {
	calls := float64(rounds + 1)
	in := math.Max(s.Price.InPerMTok, s.Price.CacheWritePerMTok)
	perCall := (float64(s.MaxPromptTokens)*in + float64(s.MaxOutputTokens)*s.Price.OutPerMTok) / 1_000_000
	return calls * perCall
}

// Spend is what the ledger holds now, read under its locks.
type Spend struct {
	// GlobalDay is today's committed USD across every org (settled holds at
	// what they booked, open holds at their estimate).
	GlobalDay float64
	// OrgDay is the org's committed USD today.
	OrgDay float64
	// OrgMonthQuestions is the org's questions this UTC month: every hold
	// but a released one.
	OrgMonthQuestions int64
	// OrgOpen is the org's turns in flight (open holds).
	OrgOpen int64
}

// Allowance is the org's entitlement to the platform assistant, read from
// its plan document: whether it holds org.assistant and its
// assistant.questions_monthly cap.
type Allowance struct {
	// Entitled is true when the plan lists org.assistant AND sets a
	// questions cap: a plan that sells the assistant only with the org's
	// own key (Team) sets none and gets no platform model.
	Entitled bool
	// QuestionsPerMonth is the plan's cap (when not Unlimited).
	QuestionsPerMonth int64
	// Unlimited is a plan cap of "no limit" (only the staff cap applies).
	Unlimited bool
}

// The cap names a refusal carries (reserve.Breach.Name and CapError.Cap).
const (
	CapPromptBound    = "prompt_bound"
	CapOrgInFlight    = "org_in_flight"
	CapOrgQuestions   = "org_questions_month"
	CapOrgDailyUSD    = "org_daily_usd"
	CapGlobalDailyUSD = "global_daily_usd"
	CapUnbounded      = "unbounded"
	CapOff            = "off"
	CapNotEntitled    = "not_entitled"
	// CapUnavailable is a meter that cannot read its inputs: it fails
	// closed.
	CapUnavailable = "unavailable"
)

// questionsCap is the org's questions cap: the lower of the plan's and the
// staff setting; the staff setting alone under an unlimited plan.
func questionsCap(s Settings, a Allowance) int64 {
	if a.Unlimited {
		return s.QuestionsPerMonth
	}
	return min(a.QuestionsPerMonth, s.QuestionsPerMonth)
}

// QuestionsCap is the org's questions cap this month (questionsCap): the
// lower of the plan's and the staff setting's. It is what a status line
// reports as "of M".
func QuestionsCap(s Settings, a Allowance) int64 { return questionsCap(s, a) }

// Request builds the reservation request of one turn, in the canonical cap
// order: the prompt bound (the first call must fit, the gateway bounds the
// rest), one turn at a time, the org's questions this month, the org's
// dollars today, the platform's dollars today. Every cap is present: the
// core reads no sentinel, so a staff cap of zero refuses every turn.
func Request(s Settings, a Allowance, sp Spend, w WorstCase) reserve.Request {
	est := EstimateUSD(s, w.rounds(s))
	return reserve.Request{Limits: []reserve.Limit{
		{Name: CapPromptBound, Unit: reserve.UnitTokens, Cap: float64(s.MaxPromptTokens), Estimate: float64(w.PromptTokens())},
		{Name: CapOrgInFlight, Unit: reserve.UnitCount, Cap: float64(s.TurnsInFlight), Committed: float64(sp.OrgOpen), Estimate: 1},
		{Name: CapOrgQuestions, Unit: reserve.UnitCount, Cap: float64(questionsCap(s, a)), Committed: float64(sp.OrgMonthQuestions), Estimate: 1},
		{Name: CapOrgDailyUSD, Unit: reserve.UnitUSD, Cap: s.OrgDailyUSD, Committed: sp.OrgDay, Estimate: est},
		{Name: CapGlobalDailyUSD, Unit: reserve.UnitUSD, Cap: s.GlobalDailyUSD, Committed: sp.GlobalDay, Estimate: est},
	}}
}

// ErrCapReached marks a turn the platform assistant will not serve. The
// org's own key (BYOK) is not affected.
var ErrCapReached = errors.New("platformassistant: the free setup assistant cannot take this question")

// CapError is a refused turn: which cap, and the words the member reads.
type CapError struct {
	// Cap is one of the Cap* names.
	Cap string
	// Message is the plain sentence the member is told.
	Message string
	// cause is the internal error behind a CapUnavailable refusal.
	cause error
}

// Cause is the internal error behind a CapUnavailable refusal (for the
// caller's log, never for the member); nil for a cap refusal.
func (e *CapError) Cause() error { return e.cause }

// Error returns the member's sentence.
func (e *CapError) Error() string { return e.Message }

// Unwrap makes every CapError an ErrCapReached.
func (e *CapError) Unwrap() error { return ErrCapReached }

// byok is the sentence every refusal ends with (ruling R-FB-4: "their own
// key keeps working").
const byok = " Your organization's own model key keeps working: add one on the Intelligence page, Providers tab."

// refusalWords explains a refused cap to the member, plainly.
var refusalWords = map[string]string{
	CapPromptBound:    "This question needs more context than the free setup assistant allows. Ask a narrower question.",
	CapOrgInFlight:    "The free setup assistant answers one question at a time for your organization. Wait for the current answer, then ask again.",
	CapOrgQuestions:   "Your organization has used this month's free setup assistant questions. They reset on the first of the month (UTC).",
	CapOrgDailyUSD:    "Your organization has used today's free setup assistant allowance. It resets at midnight UTC.",
	CapGlobalDailyUSD: "The free setup assistant has reached today's capacity for everyone. It resets at midnight UTC.",
	CapUnbounded:      "The free setup assistant could not bound the cost of this question, so it was not asked.",
	CapOff:            "The free setup assistant is switched off right now.",
	CapNotEntitled:    "The free setup assistant is not in your plan.",
	CapUnavailable:    "The free setup assistant cannot check its allowance right now, so it did not take this question. Try again in a minute.",
}

// GatewayDownWords is the member's sentence when the assistant itself (its
// harness gateway) is down or not ready: plain words, never the gateway's
// address or the dial error, which stay in the server log.
const GatewayDownWords = "The free setup assistant is unavailable right now. Try again shortly."

// Refusal is the CapError of cap.
func Refusal(cap string) *CapError {
	w, ok := refusalWords[cap]
	if !ok {
		w = "The free setup assistant cannot take this question right now."
	}
	return &CapError{Cap: cap, Message: w + byok}
}

// Explain turns a refused decision into its CapError (nil when admitted).
func Explain(d reserve.Decision) *CapError {
	switch {
	case d.Admitted:
		return nil
	case d.Refused == nil:
		return Refusal(CapUnbounded)
	}
	return Refusal(d.Refused.Name)
}

// String renders a spend for logs (amounts only).
func (sp Spend) String() string {
	return fmt.Sprintf("global_day=%.4f org_day=%.4f org_month_questions=%d org_open=%d", sp.GlobalDay, sp.OrgDay, sp.OrgMonthQuestions, sp.OrgOpen)
}
