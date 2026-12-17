package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secrulepack"
)

// The generated block of docs/code-rules-precision.md.
const (
	tableBegin = "<!-- BEGIN seccorpus table (generated: go run ./scripts/seccorpus table) -->"
	tableEnd   = "<!-- END seccorpus table -->"
)

// docPath is the precision doc, relative to the repository root.
var docPath = filepath.Join("docs", "code-rules-precision.md")

// counts reads corpus/counts.tsv: rule to results kept, excluded and
// repositories.
func counts(p paths) (map[string][3]int, error) {
	return countsAt(p.file("counts.tsv"))
}

// trainingCounts reads the vulnerable training apps' counts.tsv (lane S3);
// nil when the set has not been scanned. Those results never count
// towards precision.
func trainingCounts(p paths) (map[string][3]int, error) {
	if p.vulnapps == "" {
		return nil, nil
	}
	c, err := countsAt(filepath.Join(p.vulnapps, "counts.tsv"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	return c, err
}

// countsAt reads one counts.tsv.
func countsAt(path string) (map[string][3]int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string][3]int{}
	for i, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 4 {
			return nil, fmt.Errorf("counts.tsv:%d: %d columns", i+1, len(f))
		}
		var n [3]int
		for j := range n {
			if n[j], err = strconv.Atoi(f[j+1]); err != nil {
				return nil, fmt.Errorf("counts.tsv:%d: %w", i+1, err)
			}
		}
		out[f[0]] = n
	}
	return out, nil
}

// renderTable is the generated block: one row per rule of the pack. c is
// the precision corpus's counts; training the training apps' counts (nil
// when not scanned), shown apart and never counted towards precision.
func renderTable(man secrulepack.Manifest, c, training map[string][3]int, rewritten map[string]rewrittenRule) string {
	rules := append([]secrulepack.Rule(nil), man.Rules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	var b strings.Builder
	b.WriteString(tableBegin + "\n\n")
	fmt.Fprintf(&b, "Pack `observer-code` %s, %d rules.\n\n", man.Version, len(rules))
	for _, r := range rules {
		if p := r.Precision; p != nil && p.Passes != nil && p.Passes.SecondPassPending > 0 {
			fmt.Fprintf(&b, "These figures come from ONE labelling pass: side a labelled all %d results and the side-b batches are prepared but not yet labelled, so \"True (both)\" counts side a's verdict alone, no disagreement or kappa can exist yet, and no rule may block on them.\n\n", p.Passes.SecondPassPending+p.Passes.Results)
			break
		}
		if p := r.Precision; p != nil && p.OneEffectivePass() {
			fmt.Fprintf(&b, "These figures come from ONE effective labelling pass: the two passes agree on every verdict and reason code (%d of %d) and the second pass is not attested isolated, so no kappa is given and no rule may block on them.\n\n", p.Passes.ReasonAgreements, p.Passes.Results)
			break
		}
	}
	b.WriteString("Own samples and training-app results show a rule can fire. They are not precision figures and never count towards blocking.\n\n")
	b.WriteString("| Rule | Severity | Results | Excluded | Repos | True (both) | Disagreements | Kappa | Precision | Wilson lower | Status | Own samples | Training-app results |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rules {
		n := c[r.ID]
		prec, lower, tp, dis, kappa := "not measured", "-", "-", "-", "-"
		if p := r.Precision; p != nil {
			prec, lower = fmt.Sprintf("%.3f", p.Figure), fmt.Sprintf("%.3f", p.WilsonLower)
			tp = strconv.Itoa(int(p.Figure*float64(p.Denominator) + 0.5))
			dis = strconv.Itoa(p.ReviewerDisagreements)
			switch {
			case p.OneEffectivePass():
				kappa = "not shown (one pass)"
			case p.Kappa != nil:
				kappa = fmt.Sprintf("%.2f", *p.Kappa)
			default:
				kappa = "n/a"
			}
		}
		own := "not checked"
		if sc := r.SampleCheck; sc != nil {
			own = fmt.Sprintf("fires %d of %d, quiet %d of %d", sc.Fired, sc.Samples, sc.Quiet, sc.LookAlikes)
		}
		train := "not scanned"
		if training != nil {
			train = strconv.Itoa(training[r.ID][0])
		}
		st := status(r, n[0])
		if rw, ok := rewritten[r.ID]; ok {
			st = fmt.Sprintf("flag only, not measured: rewritten %s from its labelled results (%d results before, %d after); its figure needs a fresh labelling", rw.Date, rw.Before, rw.After)
			if r.ExcludeTests {
				st += "; test paths excluded"
			}
		}
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %d | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.ID, r.Severity, n[0], n[1], n[2], tp, dis, kappa, prec, lower, st, own, train)
	}
	b.WriteString("\n" + tableEnd)
	return b.String()
}

// status is a rule's standing against the bar, in words, with the
// rule's test-path exclusion named (lane SEC-G5).
func status(r secrulepack.Rule, results int) string {
	s := standing(r, results)
	if r.ExcludeTests {
		s += "; test paths excluded"
	}
	return s
}

// standing is a rule's standing against the bar, in words.
func standing(r secrulepack.Rule, results int) string {
	switch p := r.Precision; {
	case r.BlockingEligible():
		return "blocks (spot-checked " + r.OperatorSpotcheck.Date + ")"
	case p == nil && results > 0:
		return "flag only, not measured: results not yet labelled"
	case p == nil:
		return "flag only, not measured: no result on the corpus"
	case r.Noisy():
		return "flag only, noisy: rewrite or retire at the next pack revision"
	case p.RecomputedLower() >= secrulepack.BlockingLowerBound && !p.FullyLabelled():
		return "flag only: cleared 0.8 on a capped figure, label every result to block"
	case r.MayBlock():
		return "cleared, spot-checked, blocking off"
	case p.RecomputedLower() >= secrulepack.BlockingLowerBound && r.OperatorSpotcheck != nil:
		return "flag only: the spot-check does not clear the bar"
	case p.RecomputedLower() >= secrulepack.BlockingLowerBound:
		return "cleared 0.8: awaits the independent spot-check"
	}
	return "flag only: under the 0.8 bar"
}

// writeTable replaces the generated block of the precision doc.
func writeTable(p paths) error {
	var man secrulepack.Manifest
	if err := readJSON(filepath.Join(p.pack, secrulepack.ManifestFile), &man); err != nil {
		return err
	}
	c, err := counts(p)
	if err != nil {
		return err
	}
	training, err := trainingCounts(p)
	if err != nil {
		return err
	}
	rewritten, err := readRewritten(p)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(docPath)
	if err != nil {
		return err
	}
	s := string(b)
	i, j := strings.Index(s, tableBegin), strings.Index(s, tableEnd)
	if i < 0 || j < i {
		return fmt.Errorf("%s has no generated block", docPath)
	}
	s = s[:i] + renderTable(man, c, training, rewritten) + s[j+len(tableEnd):]
	return os.WriteFile(docPath, []byte(s), 0o644)
}
