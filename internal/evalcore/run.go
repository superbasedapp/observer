package evalcore

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Run scores every sample with every scorer, returning one Result per
// (sample, scorer). A scorer error fails CLOSED — it becomes a Passed=false
// Result marked Errored with the error in the rationale, so a broken scorer
// is visible and never silently drops a sample, and a host that keeps a
// sample's history can tell it from a real failing score. Order is stable
// (sample-major, scorer-minor).
func Run(ctx context.Context, samples []Sample, scorers []Scorer) []Result {
	out := make([]Result, 0, len(samples)*len(scorers))
	for _, s := range samples {
		for _, sc := range scorers {
			if declined := declineClipped(sc, s); declined != nil {
				out = append(out, Result{ItemID: s.ItemID, SpanID: s.SpanID, Score: *declined})
				continue
			}
			res, err := sc.Score(ctx, s)
			if err != nil {
				res = Score{Scorer: sc.Name(), Score: 0, Passed: false, Rationale: "error: " + err.Error(), Errored: true}
			}
			if res.Scorer == "" {
				res.Scorer = sc.Name()
			}
			out = append(out, Result{ItemID: s.ItemID, SpanID: s.SpanID, Score: res})
		}
	}
	return out
}

// clipRules is the table declineClipped walks: a part of the sample the host
// read clipped, the catalog test of a scorer that reads that part, and the
// rationale it is declined with.
var clipRules = []struct {
	clipped   func(s Sample) bool
	reads     func(name string) bool
	rationale string
}{
	{
		func(s Sample) bool { return s.Clipped }, ReadsContent,
		"not scored: the content is bigger than the eval read bound",
	},
	{
		func(s Sample) bool { return s.TrajectoryClipped }, ReadsTrajectory,
		"not scored: the run has more tool calls than the eval read bound",
	},
}

// declineClipped is Run's guard for a sample the host read clipped: a scorer
// the catalog says reads a clipped part answers NotScoredInputTooLarge rather
// than scoring the clipped part as if it were whole. nil when the scorer runs.
func declineClipped(sc Scorer, s Sample) *Score {
	for _, r := range clipRules {
		if r.clipped(s) && r.reads(sc.Name()) {
			return &Score{Scorer: sc.Name(), NotScored: NotScoredInputTooLarge, Rationale: r.rationale}
		}
	}
	return nil
}

// Summary is the aggregate of a run: counts + mean score, used for the run row
// and the CI --fail-under gate.
type Summary struct {
	Total     int
	Passed    int
	MeanScore float64
	// NotScored counts the results a scorer declined (Score.NotScored); they
	// are in neither Total, Passed nor MeanScore.
	NotScored int
}

// Summarize aggregates results. Mean is over all scored results; PassRate is
// Passed/Total. A not-scored result counts in NotScored only. An empty input
// (or one with nothing scored) yields a zero Total.
func Summarize(results []Result) Summary {
	var out Summary
	var sum float64
	for _, r := range results {
		if r.Score.NotScored != "" {
			out.NotScored++
			continue
		}
		out.Total++
		sum += r.Score.Score
		if r.Score.Passed {
			out.Passed++
		}
	}
	if out.Total > 0 {
		out.MeanScore = sum / float64(out.Total)
	}
	return out
}

// PassRate is Passed/Total, or 0 when Total is 0.
func (s Summary) PassRate() float64 {
	if s.Total == 0 {
		return 0
	}
	return float64(s.Passed) / float64(s.Total)
}

// BuildAll resolves every Spec to a Scorer via the registry, preserving order.
// A single unknown/invalid spec fails the whole build (a typo'd scorer name
// should be loud, not silently skipped).
func BuildAll(specs []Spec, judge JudgeClient) ([]Scorer, error) {
	out := make([]Scorer, 0, len(specs))
	for _, sp := range specs {
		sc, err := Build(sp, judge)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, nil
}

// Build resolves one Spec to a Scorer. Unknown names return an error listing
// the available scorers.
func Build(spec Spec, judge JudgeClient) (Scorer, error) {
	b, ok := registry[spec.Name]
	if !ok {
		return nil, fmt.Errorf("eval.Build: unknown scorer %q (available: %v)", spec.Name, Names())
	}
	return b(spec.Params, judge)
}

// ParseSpec parses a scorer spec string of the form "name" or
// "name:key=val,key2=val2" (the CLI + config surface). Whitespace around tokens
// is trimmed; an empty string is an error.
func ParseSpec(s string) (Spec, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Spec{}, fmt.Errorf("eval.ParseSpec: empty spec")
	}
	name, rest, hasParams := strings.Cut(s, ":")
	spec := Spec{Name: strings.TrimSpace(name)}
	if spec.Name == "" {
		return Spec{}, fmt.Errorf("eval.ParseSpec: empty scorer name in %q", s)
	}
	if !hasParams {
		return spec, nil
	}
	spec.Params = map[string]string{}
	for _, kv := range strings.Split(rest, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return Spec{}, fmt.Errorf("eval.ParseSpec: bad param %q in %q (want key=val)", kv, s)
		}
		spec.Params[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return spec, nil
}

// ParseSpecs parses a list of spec strings.
func ParseSpecs(ss []string) ([]Spec, error) {
	out := make([]Spec, 0, len(ss))
	for _, s := range ss {
		spec, err := ParseSpec(s)
		if err != nil {
			return nil, err
		}
		out = append(out, spec)
	}
	return out, nil
}

// Names returns the registered scorer names, sorted — for error messages and
// the CLI's discovery output.
func Names() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
