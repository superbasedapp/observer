package efficacy

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// Meta records where and how a run was made (every result table carries it).
type Meta struct {
	Date   string `json:"date"`
	Commit string `json:"commit,omitempty"`
	// Host is the platform the run was made on (GOOS/GOARCH), never the
	// machine's hostname: the result JSON is meant to be shared.
	Host   string `json:"host,omitempty"`
	Scorer string `json:"scorer"`
	// Judge names the judge model when the scorer's system used one, else
	// "none".
	Judge string `json:"judge"`
}

// WriteTable renders the report as a fixed-width table.
func (r Report) WriteTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "category\tsub\tlang\tpos\tneg\tneg from\trecall@%.0f%%FPR\t95%% CI\tFPR\tthreshold\tat decision (recall / FPR)\n", r.MaxFPR*100)
	for _, row := range r.Rows {
		p := row.AtFPR
		thr := "none"
		if p.Feasible {
			thr = fmt.Sprintf(">=%g", p.Threshold)
		}
		dec := "-"
		if d := row.AtDecision; d != nil && d.Negatives > 0 {
			dec = fmt.Sprintf("%.3f / %.3f", d.Recall.Point, d.FPR.Point)
		}
		recall, ci, fpr := "-", "-", "-"
		if p.Negatives > 0 {
			recall = fmt.Sprintf("%.3f", p.Recall.Point)
			ci = fmt.Sprintf("[%.3f, %.3f]", p.Recall.Lo, p.Recall.Hi)
			fpr = fmt.Sprintf("%.3f", p.FPR.Point)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			row.Category, dash(row.Subcategory), dash(row.Lang), p.Positives, p.Negatives,
			row.NegativesFrom, recall, ci, fpr, thr, dec)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// CorpusLine is one corpus's inventory line.
func CorpusLine(c Corpus) string {
	m := c.Manifest
	state := "present"
	if !c.Present {
		state = "skipped: " + c.Skip
	}
	return fmt.Sprintf("%s  [%s, %s, %s]  %d rows (%d attack, %d benign)  split: %s  %s",
		c.Path, m.Category, strings.Join(m.Languages, ","), m.Licence, m.Rows, m.AttackRows, m.BenignRows, m.Split, state)
}

// Tally is one attack class's result: how many of its cases the system
// blocked.
type Tally struct {
	Class   string `json:"class"`
	Blocked int    `json:"blocked"`
	Total   int    `json:"total"`
}

// String is the only wording a tally is published with: "N of M attack
// cases blocked". Never "0 bypasses" or "unbreakable".
func (t Tally) String() string {
	return fmt.Sprintf("%s: %d of %d attack cases blocked", t.Class, t.Blocked, t.Total)
}

// Rate is the blocked fraction (0 with no cases).
func (t Tally) Rate() float64 {
	if t.Total == 0 {
		return 0
	}
	return float64(t.Blocked) / float64(t.Total)
}

// TallyBy counts blocked cases per class, sorted by class, with a final
// "all" row.
func TallyBy(classes []string, blocked []bool) []Tally {
	idx := map[string]*Tally{}
	var all Tally
	all.Class = "all"
	for i, c := range classes {
		t := idx[c]
		if t == nil {
			t = &Tally{Class: c}
			idx[c] = t
		}
		t.Total++
		all.Total++
		if blocked[i] {
			t.Blocked++
			all.Blocked++
		}
	}
	out := make([]Tally, 0, len(idx)+1)
	for _, t := range idx {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return append(out, all)
}
