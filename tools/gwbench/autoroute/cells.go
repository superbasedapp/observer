package autoroute

// Labels every output of this mode carries where they apply.
const (
	// FirstToPublish labels a cell with no comparable published number
	// (benchmark plan rule 15, Fable F-11). It is never a "beat".
	FirstToPublish = "first to publish"
	// PlumbingLabel labels any run that touched the stand-in gateway or the
	// synthetic task set with the scripted judge.
	PlumbingLabel = "plumbing dry run on mocks; not a result"
	// Rule16Note marks a sub-millisecond value measured on a cloud session.
	Rule16Note = "sub-millisecond values from a cloud session are regression signals only (benchmark plan rule 16); publication needs the dedicated two-host setup"
	// T16Scope is the one task set a T16 verdict is given on.
	T16Scope = "T16 is compared only on RouterArena, the router's own benchmark (plan decision D-24, not taken); on any other task set the pass rule is a D2 or plumbing check, never a T16 claim"
	// NoSpend states the spend posture of every run this mode ships with.
	NoSpend = "no real provider or model call: plan decision D-22 (real-model spend) is not taken"
)

// CellRow is one row of the mode's cell table.
type CellRow struct {
	ID       string `json:"id"`
	Measures string `json:"measures"`
	Arms     string `json:"arms"`
	Repeats  string `json:"repeats"`
	PassRule string `json:"pass_rule"`
	Label    string `json:"label"`
	WaitsOn  string `json:"waits_on"`
	Verb     string `json:"verb"`
}

// Cells is the cell table: one row per cell this mode runs, in plan order.
// The handback and bench-results/w3/autoroute.md render it verbatim.
func Cells() []CellRow {
	return []CellRow{
		{
			ID:       "D4",
			Measures: "routing overhead of `auto`: end-to-end added latency p50/p99 of each arm over the direct arm through the same gateway, and the gateway's decision time p50/p99 when it exposes it in a response header",
			Arms:     "direct plan; group of N; auto policy of N (N = 2, 4, 8, 16); interleaved per repeat, arm order rotated",
			Repeats:  ">= 5 per N (rule 6); open loop at a constant rate",
			PassRule: "none: reported as measured with 95% bootstrap intervals over repeats (no comparable number exists)",
			Label:    FirstToPublish,
			WaitsOn:  "the dedicated two-host setup for any sub-millisecond number (rule 16, decision D-B1); the auto-policy admin API for the real gateway's -setup-cmd",
			Verb:     "gwbench autoroute overhead",
		},
		{
			ID:       "D5",
			Measures: "TTFT p50/p99 through auto vs the direct plan to the upstream auto chose (streaming, fixed first-byte delay per upstream), and the requests the latency objective takes to move off an upstream whose delay is raised mid-run",
			Arms:     "auto; direct plan to auto's chosen upstream; alternated request by request, order rotated per repeat",
			Repeats:  ">= 5 (rule 6); each repeat on a fresh pool so the latency estimates start empty",
			PassRule: "none: reported as measured; the switch count is shown beside an EWMA reference as a plumbing check, not a claim",
			Label:    FirstToPublish,
			WaitsOn:  "real-model TTFT needs plan decision D-22; publication on two hosts (D-B1); the auto-policy admin API for -setup-cmd",
			Verb:     "gwbench autoroute ttft",
		},
		{
			ID:       "D2",
			Measures: "cost per successful task: success with a 95% Wilson interval, total cost (inference, classifier, retry, cache, gateway) and $/success per arm",
			Arms:     "always-frontier; auto (routing on); arm order rotated per task",
			Repeats:  ">= 5 over the whole task set",
			PassRule: "auto success inside (or above) the 95% Wilson CI of always-frontier AND total cost >= 30% lower",
			Label:    "internal (no comparison)",
			WaitsOn:  "plan decision D-22 (real-model spend)",
			Verb:     "gwbench autoroute task",
		},
		{
			ID:       "T16",
			Measures: "the D2 measurement on RouterArena only",
			Arms:     "always-frontier; auto",
			Repeats:  ">= 5 over RouterArena",
			PassRule: "auto success inside (or above) the 95% Wilson CI of always-frontier AND total cost (classifier, retry, cache, gateway included) >= 30% lower",
			Label:    "compared only on RouterArena (the router's own benchmark)",
			WaitsOn:  "plan decisions D-22 (real-model spend) and D-24 (RouterArena licence); the RouterArena adapter behind TaskSet is not built",
			Verb:     "gwbench autoroute task -taskset routerarena (adapter not built)",
		},
	}
}
