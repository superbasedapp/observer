package admissionmark

// Mark is the admission decision a trace list row carries: the most
// restrictive verdict recorded for the trace, its criterion and the mode it
// was decided under (an "observe" deny did not block), plus how many verdicts
// the trace has.
type Mark struct {
	Decision    string `json:"decision"`
	CriterionID string `json:"criterion_id,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Count       int    `json:"count"`
}

// Verdict is one recorded admission verdict for a trace, as read from an
// admission events table.
type Verdict struct {
	Decision    string
	CriterionID string
	Mode        string
}

// decisionRank orders the admission vocabulary (allow | flag | redact |
// ask | deny) from least to most restrictive. redact is an output verdict's
// (an answer released with values masked, v1.49.0 output guard lane):
// more than a flag (the answer was changed), less than a refusal. A
// decision not in the table ranks 0, so a known decision always wins over
// it.
var decisionRank = map[string]int{
	"allow":  1,
	"flag":   2,
	"redact": 3,
	"ask":    4,
	"deny":   5,
}

// Rank returns the restrictiveness of decision (0 when unknown).
func Rank(decision string) int { return decisionRank[decision] }

// ModeEnforce is the stored mode of a verdict that acted on its call.
const ModeEnforce = "enforce"

// Order is a fold's ranking: the key of one verdict, compared field by field
// (higher wins). Fold keeps the highest key; on a full tie the earlier
// verdict, so a caller passing verdicts newest first gets the newest one.
type Order func(Verdict) [3]int

func enforced(v Verdict) int {
	if v.Mode == ModeEnforce {
		return 1
	}
	return 0
}

// InputOrder ranks request (admission) verdicts: the most restrictive
// decision, then an enforced verdict above an observed one of the same
// decision (v1.49 round 3, r2 output review S2: an enforced deny followed by
// a newer observed deny read "observe", as if nothing had been refused).
// A would-block (observe deny) still outranks an enforced flag: it says more
// about the request.
func InputOrder(v Verdict) [3]int { return [3]int{Rank(v.Decision), enforced(v), 0} }

// OutputOrder ranks answer (output guardrail) verdicts by what happened to
// the answer first (r2 output review S2): an enforced verdict that changed
// or withheld it (redact, ask, deny under enforce) outranks every verdict
// that did not, so an observed deny never hides an enforced redact and the
// row never reads "ok" for an answer that was withheld. Then the decision,
// then enforce above observe at an equal decision.
func OutputOrder(v Verdict) [3]int {
	acted := 0
	if enforced(v) == 1 && Rank(v.Decision) > Rank("flag") {
		acted = 1
	}
	return [3]int{acted, Rank(v.Decision), enforced(v)}
}

func higher(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// Fold returns the Mark for one trace's request verdicts (InputOrder), or
// nil when there are none.
func Fold(vs []Verdict) *Mark { return FoldBy(vs, InputOrder) }

// FoldBy returns the Mark for one trace's verdicts under order, or nil when
// there are none.
func FoldBy(vs []Verdict, order Order) *Mark {
	if len(vs) == 0 {
		return nil
	}
	best := 0
	for i := 1; i < len(vs); i++ {
		if higher(order(vs[i]), order(vs[best])) {
			best = i
		}
	}
	return &Mark{
		Decision:    vs[best].Decision,
		CriterionID: vs[best].CriterionID,
		Mode:        vs[best].Mode,
		Count:       len(vs),
	}
}

// FoldByTrace groups request verdicts by trace id (in input order) and
// folds each group under InputOrder. Verdicts with an empty trace id are
// skipped.
func FoldByTrace(traceIDs []string, vs []Verdict) map[string]*Mark {
	return FoldByTraceBy(traceIDs, vs, InputOrder)
}

// FoldByTraceBy is FoldByTrace under order (OutputOrder for answer checks).
func FoldByTraceBy(traceIDs []string, vs []Verdict, order Order) map[string]*Mark {
	groups := map[string][]Verdict{}
	for i, v := range vs {
		if traceIDs[i] == "" {
			continue
		}
		groups[traceIDs[i]] = append(groups[traceIDs[i]], v)
	}
	out := make(map[string]*Mark, len(groups))
	for id, g := range groups {
		out[id] = FoldBy(g, order)
	}
	return out
}
