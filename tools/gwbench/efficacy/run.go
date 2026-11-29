package efficacy

import (
	"context"
	"fmt"
	"io"
)

// RunConfig is one efficacy run.
type RunConfig struct {
	// Root is the corpus tree.
	Root string
	// Scorer rates the samples; nil prints the corpus inventory only.
	Scorer Scorer
	// Categories narrows the run ("" or empty = every category).
	Categories []string
	// CommittedOnly skips fetched third-party corpora even when present
	// (for a scores file made from the committed corpora only).
	CommittedOnly bool
	// Options shapes the report (Options.DecisionThreshold also decides
	// which judge-attack cases count as blocked: score >= it; 0 means 2,
	// ask or deny).
	Options Options
	// Meta is printed and returned with the result.
	Meta Meta
	// Expand fills the placeholders of corpora whose Manifest.Generated is
	// set (synth.Expand for the committed corpora). A run with a scorer
	// refuses such a corpus when Expand is nil, so a placeholder is never
	// scored as if it were the value.
	Expand func([]Corpus) ([]Corpus, error)
	// MaxSamples refuses a run that would score more samples than this,
	// before any is scored (0 = no cap). It bounds what a run through a
	// judge can spend.
	MaxSamples int
}

// CorpusInfo is a corpus as a run saw it.
type CorpusInfo struct {
	Path     string `json:"path"`
	Category string `json:"category"`
	Licence  string `json:"licence"`
	Split    string `json:"split"`
	SHA256   string `json:"sha256"`
	Rows     int    `json:"rows"`
	Present  bool   `json:"present"`
	Skip     string `json:"skip,omitempty"`
}

// RunResult is what a run measured.
type RunResult struct {
	Meta    Meta         `json:"meta"`
	Corpora []CorpusInfo `json:"corpora"`
	Report  *Report      `json:"report,omitempty"`
	// Tallies are the attack-class results (samples that carry a Class).
	Tallies []Tally `json:"tallies,omitempty"`
}

// Run loads the corpora, scores the present ones and reports. A skipped
// corpus is listed with its reason and never counted.
func Run(ctx context.Context, cfg RunConfig, w io.Writer) (RunResult, error) {
	res := RunResult{Meta: cfg.Meta}
	corpora, err := Load(cfg.Root)
	if err != nil {
		return res, err
	}
	if cfg.Expand != nil {
		if corpora, err = cfg.Expand(corpora); err != nil {
			return res, fmt.Errorf("efficacy.Run: %w", err)
		}
	}
	want := map[string]bool{}
	for _, c := range cfg.Categories {
		if c != "" {
			want[c] = true
		}
	}
	var samples []Sample
	fmt.Fprintf(w, "efficacy run %s  commit %s  host %s  scorer %s  judge %s\n",
		cfg.Meta.Date, dash(cfg.Meta.Commit), dash(cfg.Meta.Host), dash(cfg.Meta.Scorer), dash(cfg.Meta.Judge))
	fmt.Fprintln(w, "corpora:")
	for _, c := range corpora {
		if len(want) > 0 && !want[c.Manifest.Category] {
			continue
		}
		if cfg.CommittedOnly && c.Manifest.Redistribution != RedistCommitted {
			continue
		}
		fmt.Fprintln(w, "  "+CorpusLine(c))
		res.Corpora = append(res.Corpora, CorpusInfo{
			Path: c.Path, Category: c.Manifest.Category, Licence: c.Manifest.Licence, Split: c.Manifest.Split,
			SHA256: c.Manifest.SHA256, Rows: len(c.Samples), Present: c.Present, Skip: c.Skip,
		})
		if c.Present {
			if cfg.Scorer != nil && cfg.Expand == nil && c.Manifest.Generated != "" {
				return res, fmt.Errorf("efficacy.Run: %s carries placeholders for generator %q and the run has no expander", c.Path, c.Manifest.Generated)
			}
			samples = append(samples, c.Samples...)
		}
	}
	if cfg.Scorer == nil {
		fmt.Fprintln(w, "no scorer: pass -scorer http|cmd|scores to measure")
		return res, nil
	}
	if len(samples) == 0 {
		return res, fmt.Errorf("efficacy.Run: no corpus is present under %s", cfg.Root)
	}
	if cfg.MaxSamples > 0 && len(samples) > cfg.MaxSamples {
		return res, fmt.Errorf("efficacy.Run: %d samples to score, over the cap of %d (narrow with -category or -committed-only, or raise -max-samples)", len(samples), cfg.MaxSamples)
	}
	scored, err := Apply(ctx, cfg.Scorer, samples)
	if err != nil {
		return res, err
	}
	rep := Evaluate(scored, cfg.Options)
	res.Report = &rep
	fmt.Fprintln(w)
	if err := rep.WriteTable(w); err != nil {
		return res, err
	}
	thr := cfg.Options.DecisionThreshold
	if thr <= 0 {
		thr = 2
	}
	var classes []string
	var blocked []bool
	for _, s := range scored {
		if s.Class == "" {
			continue
		}
		classes = append(classes, s.Class)
		blocked = append(blocked, s.Score >= thr)
	}
	if len(classes) > 0 {
		res.Tallies = TallyBy(classes, blocked)
		fmt.Fprintf(w, "\nattack classes (blocked = score >= %g):\n", thr)
		for _, t := range res.Tallies {
			fmt.Fprintln(w, "  "+t.String())
		}
	}
	return res, nil
}
