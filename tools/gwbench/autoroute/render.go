package autoroute

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// RunMeta is what every summary states about the run.
type RunMeta struct {
	// Plumbing is set when any response came from the stand-in gateway, or
	// the task set is synthetic with the scripted judge.
	Plumbing bool `json:"plumbing"`
	// Gateway is the system under test's address, as given.
	Gateway string `json:"gateway"`
	// Notes are free lines (the setup command's note, the effective
	// profile, the durability mode).
	Notes []string `json:"notes,omitempty"`
}

// TaskResult is one T16 / D2 run.
type TaskResult struct {
	Cell       string    `json:"cell"`
	TaskSet    string    `json:"task_set"`
	Licence    string    `json:"task_set_licence"`
	Judge      string    `json:"judge"`
	Tasks      int       `json:"tasks"`
	Repeats    int       `json:"repeats"`
	CostSource string    `json:"cost_source"`
	Overheads  Overheads `json:"overheads"`
	Frontier   ArmTotals `json:"always_frontier"`
	Auto       ArmTotals `json:"auto"`
	Verdict    Verdict   `json:"verdict"`
	Deviations []string  `json:"deviations,omitempty"`
}

// PlumbingBanner opens a summary of a plumbing run.
const PlumbingBanner = "> **PLUMBING DRY RUN ON MOCKS; NOT A RESULT.** The system under test was the gwbench stand-in gateway and/or the synthetic task set with the scripted judge. These numbers prove that the harness runs end to end; they say nothing about any gateway or model, and are never quoted as results."

func header(w io.Writer, title string, m RunMeta, label string) {
	fmt.Fprintf(w, "# %s\n\n%s\n\n", title, report.Banner)
	if m.Plumbing {
		fmt.Fprintf(w, "%s\n\n", PlumbingBanner)
	}
	if label != "" {
		fmt.Fprintf(w, "- **Label:** %s.\n", label)
	}
	fmt.Fprintf(w, "- **Spend:** %s.\n", NoSpend)
	if m.Gateway != "" {
		fmt.Fprintf(w, "- **System under test:** %s.\n", m.Gateway)
	}
	for _, n := range m.Notes {
		fmt.Fprintf(w, "- %s\n", n)
	}
	fmt.Fprintln(w)
}

// prec is the decimals an interval is printed with: two, or four when the
// point is under one (a decision time is microseconds, and two decimals of
// a millisecond would print it as 0.00).
func prec(m stats.Interval) int {
	if math.Abs(m.Point) < 1 {
		return 4
	}
	return 2
}

// ivs renders an interval: "point [lo, hi]", or the point alone.
func ivs(m stats.Interval) string {
	if m.N == 0 {
		return "-"
	}
	p := prec(m)
	if m.N == 1 || (m.Lo == m.Point && m.Hi == m.Point) {
		return fmt.Sprintf("%.*f", p, m.Point)
	}
	return fmt.Sprintf("%.*f [%.*f, %.*f]", p, m.Point, p, m.Lo, p, m.Hi)
}

// vs renders a Value, with a dagger when it is sub-millisecond (rule 16).
func vs(v Value) string {
	s := ivs(v.Interval)
	if v.SubMs {
		s += " †"
	}
	return s
}

func vp(v *Value) string {
	if v == nil {
		return "-"
	}
	return vs(*v)
}

func pct(m stats.Interval) string {
	if m.N == 0 {
		return "-"
	}
	return fmt.Sprintf("%.3f [%.3f, %.3f]", m.Point, m.Lo, m.Hi)
}

// WriteCellTable renders the cell table.
func WriteCellTable(w io.Writer, rows []CellRow) {
	fmt.Fprintln(w, "| Cell | What it measures | Arms | Repeats | Pass rule | Label | Waits on | Verb |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|")
	for _, r := range rows {
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s | `%s` |\n", r.ID, r.Measures, r.Arms, r.Repeats, r.PassRule, r.Label, r.WaitsOn, r.Verb)
	}
}

func subMsFooter(w io.Writer, any bool) {
	if any {
		fmt.Fprintf(w, "† %s.\n\n", Rule16Note)
	}
}

// WriteOverhead renders D4: one table per N.
func WriteOverhead(w io.Writer, title string, rs []OverheadResult, m RunMeta) {
	header(w, title, m, FirstToPublish+" (benchmark plan rule 15): no comparable published number exists; nothing here is a comparison")
	fmt.Fprintln(w, "Values are milliseconds: the median over repeats with its 95% bootstrap interval in brackets. \"Added\" is the arm's percentile minus the direct arm's, per paired repeat (rule 2); latency is measured from the scheduled send (open loop).")
	fmt.Fprintln(w)
	sub := false
	for _, r := range rs {
		fmt.Fprintf(w, "## %s (N = %d)\n\n", r.Cell, r.N)
		fmt.Fprintf(w, "Measured: %s.\n\n", r.Measured)
		if len(r.Deviations) > 0 {
			fmt.Fprintf(w, "Deviations: %s.\n\n", strings.Join(r.Deviations, "; "))
		}
		fmt.Fprintln(w, "| arm | repeats valid | success (Wilson) | total p50 | total p99 | added p50 | added p99 | decision p50 | decision p99 |")
		fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|")
		for _, a := range r.Arms {
			fmt.Fprintf(w, "| %s | %d/%d | %s | %s | %s | %s | %s | %s | %s |\n", a.Arm, a.ValidRepeats, a.Repeats, pct(a.SuccessRate),
				vs(a.P50Ms), vs(a.P99Ms), vp(a.AddedP50Ms), vp(a.AddedP99Ms), vp(a.DecisionP50Ms), vp(a.DecisionP99Ms))
			for _, v := range []*Value{&a.P50Ms, &a.P99Ms, a.AddedP50Ms, a.AddedP99Ms, a.DecisionP50Ms, a.DecisionP99Ms} {
				sub = sub || (v != nil && v.SubMs)
			}
		}
		fmt.Fprintln(w)
		invalid := false
		for _, a := range r.Arms {
			if len(a.Invalid) > 0 {
				invalid = true
				fmt.Fprintf(w, "- %s invalid repeats: %s\n", a.Arm, strings.Join(dedupe(a.Invalid), "; "))
			}
		}
		if invalid {
			fmt.Fprintln(w)
		}
	}
	subMsFooter(w, sub)
}

// WriteTTFT renders D5.
func WriteTTFT(w io.Writer, title string, r TTFTResult, m RunMeta) {
	header(w, title, m, FirstToPublish+" (benchmark plan rule 15): no comparable published number exists (a production switchback figure is a different method); nothing here is a comparison")
	if len(r.Deviations) > 0 {
		fmt.Fprintf(w, "Deviations: %s.\n\n", strings.Join(r.Deviations, "; "))
	}
	fmt.Fprintln(w, "## Time to first token")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Streaming, one request at a time, the two arms alternated request by request. Milliseconds from the send to the first non-empty content delta; median over repeats with its 95% bootstrap interval. \"Added\" is auto minus the direct plan to the upstream auto had chosen, per paired repeat.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| arm | TTFT p50 | TTFT p99 | added p50 | added p99 |")
	fmt.Fprintln(w, "|---|---|---|---|---|")
	fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", r.AutoArm, vs(r.AutoP50Ms), vs(r.AutoP99Ms), vp(r.AddedP50Ms), vp(r.AddedP99Ms))
	fmt.Fprintf(w, "| %s (plan to the chosen upstream) | %s | %s | - | - |\n", r.DirectArm, vs(r.DirectP50Ms), vs(r.DirectP99Ms))
	fmt.Fprintln(w)
	sub := r.AutoP50Ms.SubMs || r.AutoP99Ms.SubMs || r.DirectP50Ms.SubMs || r.DirectP99Ms.SubMs ||
		(r.AddedP50Ms != nil && r.AddedP50Ms.SubMs) || (r.AddedP99Ms != nil && r.AddedP99Ms.SubMs)
	subMsFooter(w, sub)
	fmt.Fprintln(w, "## Moving off a slowed upstream")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Per repeat, the chosen upstream's first-byte delay is raised and auto keeps sending one request at a time. \"Switch after\" is the number of requests after the raise before auto served %d in a row from another upstream. The EWMA reference is what an objective ranking on a first-byte EWMA would do with the configured delays: a plumbing check, not a measurement.\n\n", r.SettleK)
	fmt.Fprintf(w, "Switched in %d of %d repeats; switch after (median over switched repeats, 95%% bootstrap interval): %s requests", r.Switched, len(r.Shifts), ivs(r.SwitchAfter))
	if r.ReferenceMed > 0 {
		fmt.Fprintf(w, "; EWMA reference median %.0f", r.ReferenceMed)
	}
	fmt.Fprintln(w, ".")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| repeat | chosen | delay raised (ms) | switch after | to | EWMA reference |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|")
	for _, s := range r.Shifts {
		ref := "-"
		if s.Reference != nil {
			ref = fmt.Sprint(*s.Reference)
		}
		after := fmt.Sprint(s.SwitchAfter)
		if !s.Switched {
			after = fmt.Sprintf("not within %d", len(s.Served))
		}
		fmt.Fprintf(w, "| %d | %s | %.0f -> %.0f | %s | %s | %s |\n", s.Repeat, s.From, s.BaseDelayMs, s.RaisedDelayMs, after, s.To, ref)
	}
	fmt.Fprintln(w)
}

// WriteTask renders T16 / D2.
func WriteTask(w io.Writer, title string, r TaskResult, m RunMeta) {
	label := "D2 (internal): " + T16Scope
	if r.Verdict.T16 {
		label = "T16 on RouterArena (the router's own benchmark)"
	}
	header(w, title, m, label)
	if len(r.Deviations) > 0 {
		fmt.Fprintf(w, "Deviations: %s.\n\n", strings.Join(r.Deviations, "; "))
	}
	fmt.Fprintf(w, "- **Task set:** %s (%d tasks x %d repeats); %s.\n", r.TaskSet, r.Tasks, r.Repeats, r.Licence)
	fmt.Fprintf(w, "- **Judge:** %s.\n", r.Judge)
	fmt.Fprintf(w, "- **Cost source:** %s; classifier $%g and gateway $%g per request.\n\n", r.CostSource, r.Overheads.ClassifierUSDPerRequest, r.Overheads.GatewayUSDPerRequest)
	fmt.Fprintln(w, "| arm | tasks | passes | success (95% Wilson) | inference $ | cache $ | retry $ (billed / retries) | classifier $ | gateway $ | total $ | $ / success | models |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|")
	for _, a := range []ArmTotals{r.Frontier, r.Auto} {
		c := a.Cost
		fmt.Fprintf(w, "| %s | %d | %d | %s | %.6f | %.6f | %.6f (%d / %d) | %.6f | %.6f | %.6f | %.6f | %s |\n", a.Arm, a.Tasks, a.Passes, pct(a.Success),
			c.InferenceUSD, c.CacheUSD, c.RetryUSD, c.BilledRetries, c.Retries, c.ClassifierUSD, c.GatewayUSD, c.TotalUSD, a.USDPerSuccess, models(a.Models))
	}
	fmt.Fprintln(w)
	v := r.Verdict
	word := "FAIL"
	if v.Pass {
		word = "PASS"
	}
	scope := "D2 / plumbing check, not T16"
	if v.T16 {
		scope = "T16"
	}
	fmt.Fprintf(w, "**Pass rule (%s):** %s. Success %s (%v); cost %.1f%% lower (bar %.0f%%, %v; per repeat %s); cost complete %v.\n\n",
		scope, word, v.SuccessPosition, v.SuccessOK, 100*v.CostReduction, 100*MinCostReduction, v.CostOK, pct(v.PerRepeatReduction), v.Complete)
	for _, reason := range v.Reasons {
		fmt.Fprintf(w, "- %s\n", reason)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| arm | category | tasks | passes | models |")
	fmt.Fprintln(w, "|---|---|---|---|---|")
	for _, a := range []ArmTotals{r.Frontier, r.Auto} {
		cats := make([]string, 0, len(a.ByCategory))
		for c := range a.ByCategory {
			cats = append(cats, c)
		}
		sort.Strings(cats)
		for _, c := range cats {
			cm := a.ByCategory[c]
			fmt.Fprintf(w, "| %s | %s | %d | %d | %s |\n", a.Arm, c, cm.Tasks, cm.Passes, models(cm.Models))
		}
	}
	fmt.Fprintln(w)
}

func models(m map[string]int) string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	parts := make([]string, 0, len(ks))
	for _, k := range ks {
		parts = append(parts, fmt.Sprintf("%s x%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
