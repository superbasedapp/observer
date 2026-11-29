package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Banner opens every summary: cloud-session numbers are never published.
const Banner = "> **CLOUD SESSION - NOT PUBLISHABLE.** These numbers come from a shared Claude Code cloud VM with the load generator, the mock and the system under test on the same host and no core isolation. They are relative signals for this session only (benchmark plan section 6, rule 16). Do not quote them outside this repository."

// Doc is everything a summary renders.
type Doc struct {
	Title  string            `json:"title"`
	Host   map[string]any    `json:"host"`
	Notes  map[string]string `json:"target_notes"`
	Cells  []Cell            `json:"cells"`
	Budget []NamedJSON       `json:"budget,omitempty"`
	Chaos  []NamedJSON       `json:"chaos,omitempty"`
	Guard  []NamedJSON       `json:"guard,omitempty"`
	Extra  []string          `json:"extra_lines,omitempty"`
}

// NamedJSON is a budget, chaos or guard result file, carried verbatim, plus
// the one-line verdict the writer computed.
type NamedJSON struct {
	Name    string         `json:"name"`
	Target  string         `json:"target,omitempty"`
	Verdict string         `json:"verdict"`
	Body    map[string]any `json:"body"`
}

func f2(x float64) string { return fmt.Sprintf("%.2f", x) }

func iv(m Metric) string {
	if m.N == 0 {
		return "-"
	}
	if m.N == 1 || (m.Lo == m.Point && m.Hi == m.Point) {
		return f2(m.Point)
	}
	return fmt.Sprintf("%s [%s, %s]", f2(m.Point), f2(m.Lo), f2(m.Hi))
}

// WriteMarkdown renders the summary.
func WriteMarkdown(w io.Writer, d Doc) {
	fmt.Fprintf(w, "# %s\n\n%s\n\n", d.Title, Banner)
	if len(d.Host) > 0 {
		keys := make([]string, 0, len(d.Host))
		for k := range d.Host {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintln(w, "## Host")
		fmt.Fprintln(w)
		for _, k := range keys {
			fmt.Fprintf(w, "- %s: %v\n", k, d.Host[k])
		}
		fmt.Fprintln(w)
	}
	if len(d.Notes) > 0 {
		fmt.Fprintln(w, "## Systems under test (effective profile, durability)")
		fmt.Fprintln(w)
		keys := make([]string, 0, len(d.Notes))
		for k := range d.Notes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "- **%s**: %s\n", k, d.Notes[k])
		}
		fmt.Fprintln(w)
	}
	for _, l := range d.Extra {
		fmt.Fprintln(w, l)
	}
	if len(d.Extra) > 0 {
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "## Latency cells")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Every value is the median over repeats with its 95% bootstrap interval in brackets, in milliseconds. Latency is measured from the scheduled send time (open loop). \"Added\" is the target's percentile minus the direct baseline's, per paired repeat (rule 2).")
	fmt.Fprintln(w)
	for _, c := range d.Cells {
		fmt.Fprintf(w, "### %s\n\n", c.Name)
		if len(c.Targets) > 0 {
			t0 := c.Targets[0]
			shape := fmt.Sprintf("open loop, %g rps offered", t0.Rate)
			if t0.ClosedLoop {
				shape = fmt.Sprintf("closed loop, concurrency %d (coordinated omission possible)", t0.Concurrency)
			}
			fmt.Fprintf(w, "Prompt %d tokens (%d-byte body), stream=%v, %s, warm-up %.0fs, run %.0fs per repeat.\n\n", t0.PromptTokens, t0.BodyBytes, t0.Stream, shape, t0.WarmupSec, t0.DurationSec)
			if len(t0.Deviations) > 0 {
				fmt.Fprintf(w, "Methodology deviations (section 6.1): %s.\n\n", strings.Join(t0.Deviations, "; "))
			}
		}
		fmt.Fprintln(w, "| target | label | repeats valid | ok rate | success rps | total p50 | total p99 | TTFT p50 | TTFT p99 | added p50 | added p99 | added TTFT p99 | SUT CPU-s / 1k | SUT peak MB | driver CPU % | skew p99 |")
		fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
		for _, t := range c.Targets {
			cpu, mem := "-", "-"
			if t.SUTCPUSecPer1k != nil {
				cpu = iv(*t.SUTCPUSecPer1k)
			}
			if t.SUTMemPeakMB != nil {
				mem = iv(*t.SUTMemPeakMB)
			}
			ok := fmt.Sprintf("%.4f", t.SuccessRate.Point)
			fmt.Fprintf(w, "| %s | %s | %d/%d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				t.Target, t.Label, t.ValidRepeats, t.Repeats, ok, iv(t.SuccessRPS),
				iv(t.TotalMs["p50"]), iv(t.TotalMs["p99"]), iv(t.TTFTMs["p50"]), iv(t.TTFTMs["p99"]),
				iv(t.AddedTotalMs["p50"]), iv(t.AddedTotalMs["p99"]), iv(t.AddedTTFTMs["p99"]), cpu, mem, iv(t.DriverCPUPct), iv(t.SkewP99Ms))
		}
		fmt.Fprintln(w)
		for _, t := range c.Targets {
			if len(t.Errors) > 0 || len(t.Invalid) > 0 {
				fmt.Fprintf(w, "- %s: errors %v", t.Target, t.Errors)
				if len(t.Invalid) > 0 {
					fmt.Fprintf(w, "; invalid repeats: %s", strings.Join(dedupe(t.Invalid), "; "))
				}
				fmt.Fprintln(w)
			}
		}
		fmt.Fprintln(w)
	}
	section := func(title string, xs []NamedJSON) {
		if len(xs) == 0 {
			return
		}
		fmt.Fprintf(w, "## %s\n\n", title)
		for _, x := range xs {
			fmt.Fprintf(w, "- **%s** (%s): %s\n", x.Name, x.Target, x.Verdict)
		}
		fmt.Fprintln(w)
	}
	section("Budget overshoot (F1)", d.Budget)
	section("Failure modes (chaos)", d.Chaos)
	section("Guard", d.Guard)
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
